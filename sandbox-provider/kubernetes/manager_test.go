package kubernetes_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/sandbox-provider/kubernetes"
	"github.com/curu-labs/vbot-controld/tenant"
)

type memRoundTripper struct {
	handler http.Handler
}

func (rt memRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestKubernetesSandboxPoolProvisionQuotaOwnershipAndIdleReap(t *testing.T) {
	var mu sync.Mutex
	createdPods := make(map[string]map[string]any)

	k8sMux := http.NewServeMux()
	k8sMux.HandleFunc("/api/v1/namespaces/vbot-sandboxes/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sa-token-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var pod map[string]any
		if err := json.Unmarshal(raw, &pod); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		meta := pod["metadata"].(map[string]any)
		name := meta["name"].(string)
		mu.Lock()
		createdPods[name] = pod
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(raw)
	})
	k8sMux.HandleFunc("/api/v1/namespaces/vbot-sandboxes/pods/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		parts := strings.Split(r.URL.Path, "/")
		name := parts[len(parts)-1]
		mu.Lock()
		delete(createdPods, name)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"Success"}`))
	})

	driver := kubernetes.NewDriver(kubernetes.Config{
		APIServerURL:     "https://k8s.internal",
		Namespace:        "vbot-sandboxes",
		BearerToken:      "sa-token-secret",
		RuntimeClassName: "kata",
		HTTPClient:       &http.Client{Transport: memRoundTripper{handler: k8sMux}},
	})

	authn := tenant.NewAuthenticator("cluster-jwt-secret")
	mgr := sandboxprovider.NewManager(driver, authn, nil, sandboxprovider.ManagerConfig{
		ControlPlaneWSURL:   "ws://vbot-controld.vbot-system.svc:8787/ws/runner",
		MaxSandboxesPerUser: 2,
		IdleTTL:             10 * time.Minute,
	})

	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice@example.com"}
	bob := tenant.Principal{OrgID: "org_acme", UserID: "bob@example.com"}

	// 1. Provision first sandbox for Alice (with git bootstrap)
	sb1, err := mgr.Provision(context.Background(), alice, sandboxprovider.ProvisionRequest{
		RepoURL:   "https://git.example.com/ai/vcoder.git",
		GitBranch: "main",
	})
	if err != nil {
		t.Fatalf("provision sb1: %v", err)
	}
	if !strings.HasPrefix(sb1.SandboxID, "vm-") || sb1.Status != sandboxprovider.StatusReady {
		t.Fatalf("unexpected sandbox instance: %+v", sb1)
	}

	// Verify hardened Kata K8s Pod manifest (automountServiceAccountToken=false + git-bootstrap initContainer)
	mu.Lock()
	podObj := createdPods["vcoder-"+sb1.SandboxID]
	mu.Unlock()
	specObj := podObj["spec"].(map[string]any)
	if specObj["runtimeClassName"] != "kata" || specObj["automountServiceAccountToken"] != false {
		t.Fatalf("expected hardened kata pod spec, got %+v", specObj)
	}
	if _, hasInit := specObj["initContainers"]; !hasInit {
		t.Fatalf("expected git-bootstrap initContainer when RepoURL is set")
	}

	// 2. Calling Provision again with the same repo reuses warm sandbox `sb1`
	reused, err := mgr.Provision(context.Background(), alice, sandboxprovider.ProvisionRequest{
		RepoURL:   "https://git.example.com/ai/vcoder.git",
		GitBranch: "main",
	})
	if err != nil || reused.SandboxID != sb1.SandboxID {
		t.Fatalf("expected warm sandbox reuse (%s), got %+v (err=%v)", sb1.SandboxID, reused, err)
	}

	// 3. Provision second distinct sandbox (`ForceNew: true`), then verify 3rd hits per-user quota (2)
	sb2, err := mgr.Provision(context.Background(), alice, sandboxprovider.ProvisionRequest{ForceNew: true})
	if err != nil || sb2.SandboxID == sb1.SandboxID {
		t.Fatalf("expected distinct second sandbox, got %+v (err=%v)", sb2, err)
	}
	if _, err := mgr.Provision(context.Background(), alice, sandboxprovider.ProvisionRequest{ForceNew: true}); !errors.Is(err, tenant.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on 3rd sandbox, got %v", err)
	}

	// 4. Cross-user release & cross-user AuthorizeSandbox are strictly forbidden
	if err := mgr.Release(context.Background(), bob, sb1.SandboxID); !errors.Is(err, tenant.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Bob releases Alice's VM, got %v", err)
	}
	if err := mgr.AuthorizeSandbox(context.Background(), bob, sb1.SandboxID); !errors.Is(err, tenant.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Bob accesses Alice's VM, got %v", err)
	}
	if err := mgr.AuthorizeSandbox(context.Background(), alice, sb1.SandboxID); err != nil {
		t.Fatalf("expected Alice allowed to access her own VM, got %v", err)
	}

	// 4b. Option injection and unsafe schemes in RepoURL / GitBranch are rejected
	for _, bad := range []sandboxprovider.ProvisionRequest{
		{RepoURL: "--upload-pack=touch /tmp/pwn", ForceNew: true},
		{RepoURL: "ext::sh -c touch% /tmp/pwn", ForceNew: true},
		{RepoURL: "file:///etc/passwd", ForceNew: true},
		{RepoURL: "https://git.example.com/ai/vcoder.git", GitBranch: "--orphan=bad", ForceNew: true},
		{RepoURL: "https://git.example.com/ai/vcoder.git", GitBranch: "../refs/heads/main", ForceNew: true},
	} {
		if _, err := mgr.Provision(context.Background(), bob, bad); err == nil {
			t.Fatalf("expected malicious git clone input %+v to be rejected", bad)
		}
	}

	// 5. Alice releases sb1 cleanly; idle reaper cleans up sb2 after TTL
	if err := mgr.Release(context.Background(), alice, sb1.SandboxID); err != nil {
		t.Fatalf("release sb1: %v", err)
	}
	reaped := mgr.ReapExpired(context.Background(), time.Now().Add(15*time.Minute))
	if reaped != 1 {
		t.Fatalf("expected 1 expired sandbox reaped, got %d", reaped)
	}
	mu.Lock()
	remainingPods := len(createdPods)
	mu.Unlock()
	if remainingPods != 0 {
		t.Fatalf("expected 0 K8s pods remaining after release + reap, got %d", remainingPods)
	}
}

func TestKubernetesDriverPersistentOfficePVCHibernationAndEnvAlignment(t *testing.T) {
	var mu sync.Mutex
	pods := make(map[string]map[string]any)
	pvcs := make(map[string]map[string]any)

	k8sMux := http.NewServeMux()
	k8sMux.HandleFunc("/api/v1/namespaces/vbot-sandboxes/persistentvolumeclaims", func(w http.ResponseWriter, r *http.Request) {
		var obj map[string]any
		_ = json.NewDecoder(r.Body).Decode(&obj)
		name := obj["metadata"].(map[string]any)["name"].(string)
		mu.Lock()
		_, exists := pvcs[name]
		if !exists {
			pvcs[name] = obj
		}
		mu.Unlock()
		if exists {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(obj)
	})
	k8sMux.HandleFunc("/api/v1/namespaces/vbot-sandboxes/pods", func(w http.ResponseWriter, r *http.Request) {
		var obj map[string]any
		_ = json.NewDecoder(r.Body).Decode(&obj)
		name := obj["metadata"].(map[string]any)["name"].(string)
		mu.Lock()
		pods[name] = obj
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(obj)
	})
	k8sMux.HandleFunc("/api/v1/namespaces/vbot-sandboxes/pods/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		name := parts[len(parts)-1]
		mu.Lock()
		delete(pods, name)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	driver := kubernetes.NewDriver(kubernetes.Config{
		APIServerURL: "https://k8s.internal",
		Namespace:    "vbot-sandboxes",
		BearerToken:  "sa-token",
		HTTPClient:   &http.Client{Transport: memRoundTripper{handler: k8sMux}},
	})
	mgr := sandboxprovider.NewManager(driver, tenant.NewAuthenticator("jwt-sec"), nil, sandboxprovider.ManagerConfig{
		ControlPlaneWSURL: "ws://vbot-controld.vbot-system.svc:8787/ws/runner",
		IdleTTL:           10 * time.Minute,
	})

	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}
	inst, err := mgr.EnsureUserMachine(context.Background(), alice)
	if err != nil || !inst.Persistent || inst.Status != sandboxprovider.StatusReady {
		t.Fatalf("EnsureUserMachine failed: %+v err=%v", inst, err)
	}

	pvcName := "vcoder-ws-" + inst.SandboxID
	podName := "vcoder-" + inst.SandboxID
	mu.Lock()
	_, hasPVC := pvcs[pvcName]
	podObj := pods[podName]
	mu.Unlock()
	if !hasPVC || podObj == nil {
		t.Fatalf("expected office PVC %s and pod %s to exist", pvcName, podName)
	}
	podLabels := podObj["metadata"].(map[string]any)["labels"].(map[string]any)
	if podLabels["app.kubernetes.io/name"] != "vbot-sandbox-vm" || podLabels["app.kubernetes.io/managed-by"] != "vbot-controld" {
		t.Fatalf("unexpected pod labels: %+v", podLabels)
	}

	// Verify `machine.Dockerfile`-compatible env vars (`VCODER_CONTROL_WS`, `VCODER_RUNNER_ID`, `VCODER_DEVICE_TOKEN`)
	containers := podObj["spec"].(map[string]any)["containers"].([]any)
	envRaw, _ := json.Marshal(containers[0].(map[string]any)["env"])
	for _, wantEnv := range []string{"VCODER_CONTROL_WS", "VCODER_RUNNER_ID", "VCODER_DEVICE_TOKEN"} {
		if !strings.Contains(string(envRaw), wantEnv) {
			t.Fatalf("expected pod env to include %s, got %s", wantEnv, string(envRaw))
		}
	}

	// Idle hibernation must STOP compute Pod (`StatusStopped`) while keeping the 5Gi Office PVC intact!
	reaped := mgr.ReapExpired(context.Background(), time.Now().Add(15*time.Minute))
	if reaped != 1 {
		t.Fatalf("expected 1 persistent office VM hibernated, got %d", reaped)
	}
	mu.Lock()
	_, podStillThere := pods[podName]
	_, pvcStillThere := pvcs[pvcName]
	mu.Unlock()
	if podStillThere || !pvcStillThere {
		t.Fatalf("expected compute pod deleted (%v) and office PVC preserved (%v)", podStillThere, pvcStillThere)
	}

	// Waking re-attaches the same Office PVC cleanly
	woken, err := mgr.EnsureUserMachine(context.Background(), alice)
	if err != nil || woken.Status != sandboxprovider.StatusReady {
		t.Fatalf("wake persistent office VM failed: %+v err=%v", woken, err)
	}
}
