package kubernetes_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vbot-controld/sandbox-provider/kubernetes"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/sandbox-provider/service"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestKubernetesSandboxPoolProvisionQuotaOwnershipAndIdleReap(t *testing.T) {
	cs := fake.NewSimpleClientset()
	driver := kubernetes.NewDriver(kubernetes.Config{
		Clientset:        cs,
		Namespace:        "vcoder-sandboxes",
		RuntimeClassName: "kata",
	})

	authn := tenant.NewAuthenticator("cluster-jwt-secret")
	mgr := service.NewManager(driver, authn, nil, service.ManagerConfig{
		ControlPlaneWSURL:   "ws://agent-cored.vcoder.svc:8787/ws/runner",
		MaxSandboxesPerUser: 2,
		IdleTTL:             10 * time.Minute,
	})

	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice@example.com"}
	bob := tenant.Principal{OrgID: "org_acme", UserID: "bob@example.com"}

	// 1. Provision first sandbox for Alice (with git bootstrap)
	sb1, err := mgr.Provision(context.Background(), alice, model.ProvisionRequest{
		RepoURL:   "https://git.example.com/ai/vcoder.git",
		GitBranch: "main",
	})
	if err != nil {
		t.Fatalf("provision sb1: %v", err)
	}
	if !strings.HasPrefix(sb1.SandboxID, "vm-") || sb1.Status != model.StatusReady {
		t.Fatalf("unexpected sandbox instance: %+v", sb1)
	}

	// Verify hardened Kata K8s Pod created via client-go (automountServiceAccountToken=false + git-bootstrap initContainer)
	podObj, err := cs.CoreV1().Pods("vcoder-sandboxes").Get(context.Background(), "vcoder-"+sb1.SandboxID, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get created pod via client-go: %v", err)
	}
	if podObj.Spec.RuntimeClassName == nil || *podObj.Spec.RuntimeClassName != "kata" {
		t.Fatalf("expected kata runtimeClassName, got %+v", podObj.Spec.RuntimeClassName)
	}
	if podObj.Spec.AutomountServiceAccountToken == nil || *podObj.Spec.AutomountServiceAccountToken {
		t.Fatalf("expected automountServiceAccountToken=false, got %+v", podObj.Spec.AutomountServiceAccountToken)
	}
	if len(podObj.Spec.InitContainers) != 1 || podObj.Spec.InitContainers[0].Name != "git-bootstrap" {
		t.Fatalf("expected git-bootstrap initContainer when RepoURL is set, got %+v", podObj.Spec.InitContainers)
	}

	// 2. Calling Provision again with the same repo reuses warm sandbox `sb1`
	reused, err := mgr.Provision(context.Background(), alice, model.ProvisionRequest{
		RepoURL:   "https://git.example.com/ai/vcoder.git",
		GitBranch: "main",
	})
	if err != nil || reused.SandboxID != sb1.SandboxID {
		t.Fatalf("expected warm sandbox reuse (%s), got %+v (err=%v)", sb1.SandboxID, reused, err)
	}

	// 3. Provision second distinct sandbox (`ForceNew: true`), then verify 3rd hits per-user quota (2)
	sb2, err := mgr.Provision(context.Background(), alice, model.ProvisionRequest{ForceNew: true})
	if err != nil || sb2.SandboxID == sb1.SandboxID {
		t.Fatalf("expected distinct second sandbox, got %+v (err=%v)", sb2, err)
	}
	if _, err := mgr.Provision(context.Background(), alice, model.ProvisionRequest{ForceNew: true}); !errors.Is(err, tenant.ErrQuotaExceeded) {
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
	for _, bad := range []model.ProvisionRequest{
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
	podList, err := cs.CoreV1().Pods("vcoder-sandboxes").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list pods: %v", err)
	}
	if len(podList.Items) != 0 {
		t.Fatalf("expected 0 K8s pods remaining after release + reap, got %d", len(podList.Items))
	}
}

func TestKubernetesDriverPersistentOfficePVCHibernationStatusAndStorageRetention(t *testing.T) {
	cs := fake.NewSimpleClientset()
	driver := kubernetes.NewDriver(kubernetes.Config{
		Clientset:        cs,
		Namespace:        "vcoder-sandboxes",
		StorageClassName: "gp3",
	})
	mgr := service.NewManager(driver, tenant.NewAuthenticator("jwt-sec"), nil, service.ManagerConfig{
		ControlPlaneWSURL: "ws://agent-cored.vcoder-system.svc:8787/ws/runner",
		IdleTTL:           10 * time.Minute,
	})

	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}
	inst, err := mgr.EnsureUserMachine(context.Background(), alice)
	if err != nil || !inst.Persistent || inst.Status != model.StatusReady {
		t.Fatalf("EnsureUserMachine failed: %+v err=%v", inst, err)
	}

	pvcName := "vcoder-ws-" + inst.SandboxID
	podName := "vcoder-" + inst.SandboxID
	pvcObj, err := cs.CoreV1().PersistentVolumeClaims("vcoder-sandboxes").Get(context.Background(), pvcName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected office PVC %s to exist: %v", pvcName, err)
	}
	if pvcObj.Spec.StorageClassName == nil || *pvcObj.Spec.StorageClassName != "gp3" {
		t.Fatalf("expected storageClassName=gp3, got %+v", pvcObj.Spec.StorageClassName)
	}
	podObj, err := cs.CoreV1().Pods("vcoder-sandboxes").Get(context.Background(), podName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected pod %s to exist: %v", podName, err)
	}
	podObj.Status.Phase = corev1.PodRunning
	podObj.Spec.NodeName = "node-worker-01"
	_, _ = cs.CoreV1().Pods("vcoder-sandboxes").Update(context.Background(), podObj, metav1.UpdateOptions{})

	st, err := driver.StatusSandbox(context.Background(), inst.SandboxID)
	if err != nil || st.State != model.RuntimeStateRunning || st.Node != "node-worker-01" {
		t.Fatalf("expected running status on node-worker-01, got %+v (err=%v)", st, err)
	}

	// Verify `machine.Dockerfile`-compatible env vars (`VCODER_CONTROL_WS`, `VCODER_RUNNER_ID`, `VCODER_DEVICE_TOKEN`)
	envRaw, _ := json.Marshal(podObj.Spec.Containers[0].Env)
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
	if _, err := cs.CoreV1().Pods("vcoder-sandboxes").Get(context.Background(), podName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected compute pod deleted on hibernate, got err=%v", err)
	}
	if _, err := cs.CoreV1().PersistentVolumeClaims("vcoder-sandboxes").Get(context.Background(), pvcName, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected office PVC preserved on hibernate: %v", err)
	}

	// StatusSandbox reports `stopped` when Pod is gone but persistent PVC remains
	st, err = driver.StatusSandbox(context.Background(), inst.SandboxID)
	if err != nil || st.State != model.RuntimeStateStopped {
		t.Fatalf("expected stopped status while hibernated with PVC intact, got %+v (err=%v)", st, err)
	}

	// Waking re-attaches the same Office PVC cleanly
	woken, err := mgr.EnsureUserMachine(context.Background(), alice)
	if err != nil || woken.Status != model.StatusReady {
		t.Fatalf("wake persistent office VM failed: %+v err=%v", woken, err)
	}

	// Releasing a persistent machine (`purgeStorage=false`) deletes Pod while preserving PVC (4A policy)
	if err := mgr.Release(context.Background(), alice, inst.SandboxID); err != nil {
		t.Fatalf("release persistent machine: %v", err)
	}
	if _, err := cs.CoreV1().Pods("vcoder-sandboxes").Get(context.Background(), podName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected pod deleted on release, got err=%v", err)
	}
	if _, err := cs.CoreV1().PersistentVolumeClaims("vcoder-sandboxes").Get(context.Background(), pvcName, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected persistent PVC retained on release (purgeStorage=false): %v", err)
	}

	// Explicit purge (`purgeStorage=true`) deletes both Pod and PVC, yielding `absent`
	if err := driver.DestroySandboxWithOptions(context.Background(), inst.SandboxID, true); err != nil {
		t.Fatalf("explicit purge storage: %v", err)
	}
	st, err = driver.StatusSandbox(context.Background(), inst.SandboxID)
	if err != nil || st.State != model.RuntimeStateAbsent {
		t.Fatalf("expected absent status after explicit storage purge, got %+v (err=%v)", st, err)
	}
}
