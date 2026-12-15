package kubernetes_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/sandbox-provider/kubernetes"
	"github.com/curu-labs/vbot-controld/tenant"
	_ "modernc.org/sqlite"
)

type memRoundTripper struct {
	handler http.Handler
}

func checkRestricted(t *testing.T, container map[string]any) {
	t.Helper()
	sc := container["securityContext"].(map[string]any)
	drop := sc["capabilities"].(map[string]any)["drop"]
	if sc["allowPrivilegeEscalation"] != false || sc["runAsNonRoot"] != true || !reflect.DeepEqual(drop, []any{"ALL"}) {
		t.Fatalf("container %s lacks restricted security context: %+v", container["name"], sc)
	}
}

func (rt memRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func existingPVC(w http.ResponseWriter, name string) {
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"reason": "AlreadyExists", "details": map[string]string{"name": name},
	})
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
	checkRestricted(t, specObj["initContainers"].([]any)[0].(map[string]any))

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
			existingPVC(w, name)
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
		APIServerURL:     "https://k8s.internal",
		Namespace:        "vbot-sandboxes",
		StorageClassName: "longhorn",
		BearerToken:      "sa-token",
		HTTPClient:       &http.Client{Transport: memRoundTripper{handler: k8sMux}},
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
	pvcObj, hasPVC := pvcs[pvcName]
	podObj := pods[podName]
	mu.Unlock()
	if !hasPVC || podObj == nil {
		t.Fatalf("expected office PVC %s and pod %s to exist", pvcName, podName)
	}
	pvc := pvcObj["spec"].(map[string]any)
	if pvc["storageClassName"] != "longhorn" || pvc["resources"].(map[string]any)["requests"].(map[string]any)["storage"] != "5Gi" {
		t.Fatalf("unexpected workspace volume: %+v", pvc)
	}
	spec := podObj["spec"].(map[string]any)
	if _, ok := spec["runtimeClassName"]; ok || spec["automountServiceAccountToken"] != false {
		t.Fatal("default-runtime runner must omit runtimeClassName and service account mounts")
	}
	sc := spec["securityContext"].(map[string]any)
	if sc["runAsUser"] != float64(1000) || sc["runAsGroup"] != float64(1000) || sc["fsGroup"] != float64(1000) ||
		sc["seccompProfile"].(map[string]any)["type"] != "RuntimeDefault" {
		t.Fatalf("unexpected Pod security context: %+v", sc)
	}
	volume := spec["volumes"].([]any)[0].(map[string]any)
	if volume["persistentVolumeClaim"].(map[string]any)["claimName"] != pvcName {
		t.Fatal("workspace is not backed by the user's PVC")
	}
	podLabels := podObj["metadata"].(map[string]any)["labels"].(map[string]any)
	if podLabels["app.kubernetes.io/name"] != "vbot-sandbox-vm" || podLabels["app.kubernetes.io/managed-by"] != "vbot-controld" {
		t.Fatalf("unexpected pod labels: %+v", podLabels)
	}

	// Verify `machine.Dockerfile`-compatible env vars (`VCODER_CONTROL_WS`, `VCODER_RUNNER_ID`, `VCODER_DEVICE_TOKEN`)
	runner := spec["containers"].([]any)[0].(map[string]any)
	checkRestricted(t, runner)
	mount := runner["volumeMounts"].([]any)[0].(map[string]any)
	if mount["name"] != volume["name"] || mount["mountPath"] != "/workspace" || mount["readOnly"] == true {
		t.Fatalf("unexpected workspace mount: %+v", mount)
	}
	args := []any{"--connect", "ws://vbot-controld.vbot-system.svc:8787/ws/runner", "--runner-id", inst.SandboxID,
		"--workspace", "/workspace", "--mode", "vm", "--token", "$(VCODER_RUNNER_TOKEN)"}
	if !reflect.DeepEqual(runner["args"], args) {
		t.Fatal("runner arguments do not match the machine entrypoint")
	}
	envRaw, _ := json.Marshal(runner["env"])
	for _, wantEnv := range []string{"VCODER_CONTROL_WS", "VCODER_RUNNER_ID", "VCODER_DEVICE_TOKEN", "VCODER_RUNNER_TOKEN"} {
		if !strings.Contains(string(envRaw), wantEnv) {
			t.Fatalf("expected pod env to include %s", wantEnv)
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

type runnerWaitFunc func(context.Context, string) error

func (f runnerWaitFunc) WaitForRunner(ctx context.Context, id string) error { return f(ctx, id) }

func TestFailedPodCreationKeepsOnlyConfirmedWorkspaces(t *testing.T) {
	alice := tenant.Principal{OrgID: "org", UserID: "alice"}
	id := sandboxprovider.UserMachineID(alice)
	for _, tc := range []struct {
		name        string
		pvcResponse func(http.ResponseWriter)
		keep        bool
	}{
		{"created", func(w http.ResponseWriter) { w.WriteHeader(http.StatusCreated) }, true},
		{"existing", func(w http.ResponseWriter) { existingPVC(w, "vcoder-ws-"+id) }, true},
		{"quota denied", func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }, false},
		{"unknown conflict", func(w http.ResponseWriter) { w.WriteHeader(http.StatusConflict) }, false},
		{"different claim", func(w http.ResponseWriter) { existingPVC(w, "other") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1)
			store, err := sandboxprovider.NewSQLMetadataStore(db, false)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			allowPod := false
			client := &http.Client{Transport: memRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/test/") {
				case "POST persistentvolumeclaims":
					if allowPod {
						existingPVC(w, "vcoder-ws-"+id)
					} else {
						tc.pvcResponse(w)
					}
				case "POST pods":
					if !tc.keep {
						t.Fatal("attempted Pod before confirming the PVC")
					}
					if !allowPod {
						http.Error(w, "pod quota exceeded", http.StatusForbidden)
						cancel() // A disconnected caller must not cancel metadata persistence.
						return
					}
					w.WriteHeader(http.StatusCreated)
				default:
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			})}}
			driver := kubernetes.NewDriver(kubernetes.Config{APIServerURL: "https://k8s.test", Namespace: "test", HTTPClient: client})
			cfg := sandboxprovider.ManagerConfig{MetadataStore: store}
			mgr := sandboxprovider.NewManager(driver, nil, nil, cfg)
			_, err = mgr.EnsureUserMachine(ctx, alice)
			if err == nil || errors.Is(err, sandboxprovider.ErrWorkspaceRetained) != tc.keep {
				t.Fatalf("unexpected failure: %v", err)
			}
			// A fresh manager must see the authoritative state after a restart.
			mgr = sandboxprovider.NewManager(driver, nil, nil, cfg)
			items := mgr.ListForUser(alice)
			if !tc.keep {
				if len(items) != 0 {
					t.Fatalf("unconfirmed claim has a machine record: %v", items)
				}
				return
			}
			if !strings.Contains(err.Error(), "pod quota exceeded") || len(items) != 1 || items[0].Status != sandboxprovider.StatusStopped ||
				items[0].SandboxID != id || !items[0].Persistent {
				t.Fatalf("expected the stopped workspace and original error: %v %v", items, err)
			}
			allowPod = true
			if m, err := mgr.EnsureUserMachine(t.Context(), alice); err != nil || m.SandboxID != id || m.Status != sandboxprovider.StatusReady {
				t.Fatalf("retry: %v %v", m, err)
			}
		})
	}
}

func TestRegistrationTimeoutPreservesMachineAndVolume(t *testing.T) {
	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org", UserID: "alice"}
	id := sandboxprovider.UserMachineID(alice)
	var pvcExists, podExists, online, allowDestroy bool
	var pvcCreates int
	client := &http.Client{Transport: memRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/test/") {
		case "POST persistentvolumeclaims":
			if pvcExists {
				existingPVC(w, "vcoder-ws-"+id)
				return
			}
			pvcExists = true
			pvcCreates++
		case "POST pods":
			podExists = true
		case "DELETE pods/vcoder-" + id:
			podExists = false
		case "DELETE persistentvolumeclaims/vcoder-ws-" + id:
			if !allowDestroy {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			pvcExists = false
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	})}}
	driver := kubernetes.NewDriver(kubernetes.Config{APIServerURL: "https://k8s.test", Namespace: "test", HTTPClient: client})
	waiter := runnerWaitFunc(func(ctx context.Context, runnerID string) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) < 2*time.Minute || runnerID != id {
			t.Fatal("expected configured cold-start timeout and runner ID")
		}
		if !online {
			return context.DeadlineExceeded
		}
		return nil
	})
	mgr := sandboxprovider.NewManager(driver, nil, waiter, sandboxprovider.ManagerConfig{
		WaitForRunnerOnline: true, ReadyTimeout: 3 * time.Minute,
	})
	for range 2 { // first start and a failed wake must both retain the workspace
		_, err := mgr.EnsureUserMachine(ctx, alice)
		items := mgr.ListForUser(alice)
		if !errors.Is(err, context.DeadlineExceeded) || podExists || !pvcExists || len(items) != 1 || items[0].Status != sandboxprovider.StatusStopped {
			t.Fatalf("timeout: err=%v pod=%v pvc=%v machines=%v", err, podExists, pvcExists, items)
		}
	}
	online = true
	if m, err := mgr.EnsureUserMachine(ctx, alice); err != nil || m.Status != sandboxprovider.StatusReady || !podExists || pvcCreates != 1 {
		t.Fatalf("wake: err=%v pod=%v PVC creations=%d", err, podExists, pvcCreates)
	}
	if err := mgr.Release(ctx, alice, id); err == nil || len(mgr.ListForUser(alice)) != 1 {
		t.Fatal("failed PVC deletion must leave a retryable machine record")
	}
	allowDestroy = true
	if err := mgr.Release(ctx, alice, id); err != nil || pvcExists || len(mgr.ListForUser(alice)) != 0 {
		t.Fatalf("explicit release: err=%v PVC=%v", err, pvcExists)
	}
}

func TestWakeWaitsForTerminatingPodAndReadsRotatedToken(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	creates, deletes := 0, 0
	client := &http.Client{Transport: memRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/persistentvolumeclaims") {
			if r.Header.Get("Authorization") != "Bearer first" {
				t.Fatal("missing initial service account token")
			}
			if err := os.WriteFile(file, []byte("second\n"), 0600); err != nil {
				t.Fatal(err)
			}
			existingPVC(w, "vcoder-ws-vm-test")
			return
		}
		if r.Header.Get("Authorization") != "Bearer second" {
			t.Fatal("did not pick up rotated token")
		}
		if r.Method == http.MethodDelete {
			deletes++
			return
		}
		creates++
		if creates <= 2 {
			w.WriteHeader(http.StatusConflict)
		}
	})}}
	driver := kubernetes.NewDriver(kubernetes.Config{
		APIServerURL: "https://k8s.test", Namespace: "test", BearerTokenFile: file, HTTPClient: client,
	})
	_, err := driver.StartSandbox(context.Background(), sandboxprovider.SandboxSpec{SandboxID: "vm-test"})
	if err != nil || creates != 3 || deletes != 1 {
		t.Fatalf("wake: err=%v creates=%d deletes=%d", err, creates, deletes)
	}
}
