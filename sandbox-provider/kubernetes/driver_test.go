package kubernetes_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/kubernetes"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestKubernetesSandboxPoolProvisionQuotaOwnershipAndIdleReap(t *testing.T) {
	cs := fake.NewSimpleClientset()
	driver := kubernetes.NewDriver(kubernetes.Config{
		Clientset:        cs,
		Namespace:        "vbot-sandboxes",
		RuntimeClassName: "kata",
	})

	authn := tenant.NewAuthenticator("cluster-jwt-secret")
	mgr := service.NewManager(driver, authn, nil, service.ManagerConfig{
		ControlPlaneWSURL: "ws://vbot-controld.vbot-system.svc:8787/ws/runner",
		IdleTTL:           10 * time.Minute,
	})

	alice := tenant.Principal{OrgID: "default", UserID: "u1001", Username: "alice"}
	bob := tenant.Principal{OrgID: "default", UserID: "u1002", Username: "bob"}

	// 1. Provision single dedicated sandbox for Alice
	sb1, err := mgr.Provision(context.Background(), alice, model.ProvisionRequest{})
	if err != nil {
		t.Fatalf("provision sb1: %v", err)
	}
	if sb1.SandboxID != "vbot-sandbox-alice-u1001" || sb1.Status != model.StatusReady {
		t.Fatalf("unexpected sandbox instance: %+v", sb1)
	}

	// Verify hardened Kata K8s Pod created via client-go (automountServiceAccountToken=false)
	podObj, err := cs.CoreV1().Pods("vbot-sandboxes").Get(context.Background(), sb1.SandboxID, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get created pod via client-go: %v", err)
	}
	if podObj.Spec.RuntimeClassName == nil || *podObj.Spec.RuntimeClassName != "kata" {
		t.Fatalf("expected kata runtimeClassName, got %+v", podObj.Spec.RuntimeClassName)
	}
	if podObj.Spec.AutomountServiceAccountToken == nil || *podObj.Spec.AutomountServiceAccountToken {
		t.Fatalf("expected automountServiceAccountToken=false, got %+v", podObj.Spec.AutomountServiceAccountToken)
	}

	// 2. Calling Provision again returns the same per-user sandbox
	reused, err := mgr.Provision(context.Background(), alice, model.ProvisionRequest{ForceNew: true})
	if err != nil || reused.SandboxID != sb1.SandboxID {
		t.Fatalf("expected single per-user sandbox reuse (%s), got %+v (err=%v)", sb1.SandboxID, reused, err)
	}

	// 3. Cross-user release & cross-user AuthorizeSandbox are strictly forbidden
	if err := mgr.Release(context.Background(), bob, sb1.SandboxID); !errors.Is(err, tenant.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Bob releases Alice's VM, got %v", err)
	}
	if err := mgr.AuthorizeSandbox(context.Background(), bob, sb1.SandboxID); !errors.Is(err, tenant.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Bob accesses Alice's VM, got %v", err)
	}
	if err := mgr.AuthorizeSandbox(context.Background(), alice, sb1.SandboxID); err != nil {
		t.Fatalf("expected Alice allowed to access her own VM, got %v", err)
	}

	// 3b. Option injection and unsafe schemes in RepoURL / GitBranch are rejected
	for _, bad := range []model.ProvisionRequest{
		{RepoURL: "--upload-pack=touch /tmp/pwn"},
		{RepoURL: "ext::sh -c touch% /tmp/pwn"},
		{RepoURL: "file:///etc/passwd"},
		{RepoURL: "https://git.example.com/ai/vbot.git", GitBranch: "--orphan=bad"},
		{RepoURL: "https://git.example.com/ai/vbot.git", GitBranch: "../refs/heads/main"},
	} {
		if _, err := mgr.Provision(context.Background(), bob, bad); err == nil {
			t.Fatalf("expected malicious git clone input %+v to be rejected", bad)
		}
	}

	// 4. Direct git-bootstrap initContainer spec enforces PodSecurity restricted
	gitPod := driver.BuildPod(model.SandboxSpec{
		SandboxID:         "vbot-sandbox-bob-u1002",
		OwnerUserID:       "u1002",
		Username:          "bob",
		RepoURL:           "https://git.example.com/ai/vbot.git",
		GitBranch:         "main",
		ControlPlaneWSURL: "ws://vbot-controld.vbot-system.svc:8787/ws/runner",
	})
	if len(gitPod.Spec.InitContainers) != 1 || gitPod.Spec.InitContainers[0].Name != "git-bootstrap" {
		t.Fatalf("expected git-bootstrap initContainer when RepoURL is set, got %+v", gitPod.Spec.InitContainers)
	}
	gitSec := gitPod.Spec.InitContainers[0].SecurityContext
	if gitSec == nil || gitSec.AllowPrivilegeEscalation == nil || *gitSec.AllowPrivilegeEscalation || gitSec.Capabilities == nil || len(gitSec.Capabilities.Drop) == 0 {
		t.Fatalf("expected hardened PodSecurity-restricted SecurityContext on git-bootstrap initContainer, got %+v", gitSec)
	}

	// 5. Alice releases sb1 cleanly (compute Pod deleted, persistent PVC preserved)
	if err := mgr.Release(context.Background(), alice, sb1.SandboxID); err != nil {
		t.Fatalf("release sb1: %v", err)
	}
	podList, err := cs.CoreV1().Pods("vbot-sandboxes").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list pods: %v", err)
	}
	if len(podList.Items) != 0 {
		t.Fatalf("expected 0 K8s pods remaining after release, got %d", len(podList.Items))
	}
}

func TestKubernetesDriverPersistentOfficePVCHibernationStatusAndStorageRetention(t *testing.T) {
	cs := fake.NewSimpleClientset()
	driver := kubernetes.NewDriver(kubernetes.Config{
		Clientset:        cs,
		Namespace:        "vbot-sandboxes",
		StorageClassName: "gp3",
	})
	mgr := service.NewManager(driver, tenant.NewAuthenticator("jwt-sec"), nil, service.ManagerConfig{
		ControlPlaneWSURL: "ws://agent-cored.vcoder-system.svc:8787/ws/runner",
		IdleTTL:           10 * time.Minute,
	})

	alice := tenant.Principal{OrgID: "default", UserID: "u1001", Username: "Alice.Li"}
	inst, err := mgr.EnsureUserMachine(context.Background(), alice)
	if err != nil || !inst.Persistent || inst.Status != model.StatusReady {
		t.Fatalf("EnsureUserMachine failed: %+v err=%v", inst, err)
	}
	if inst.SandboxID != "vbot-sandbox-alice-li-u1001" {
		t.Fatalf("expected deterministic naming vbot-sandbox-alice-li-u1001, got %q", inst.SandboxID)
	}

	pvcName := inst.SandboxID
	podName := inst.SandboxID
	pvcObj, err := cs.CoreV1().PersistentVolumeClaims("vbot-sandboxes").Get(context.Background(), pvcName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected office PVC %s to exist: %v", pvcName, err)
	}
	if pvcObj.Spec.StorageClassName == nil || *pvcObj.Spec.StorageClassName != "gp3" {
		t.Fatalf("expected storageClassName=gp3, got %+v", pvcObj.Spec.StorageClassName)
	}
	podObj, err := cs.CoreV1().Pods("vbot-sandboxes").Get(context.Background(), podName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected pod %s to exist: %v", podName, err)
	}
	podObj.Status.Phase = corev1.PodRunning
	podObj.Status.PodIP = "10.244.1.23"
	podObj.Spec.NodeName = "node-worker-01"
	_, _ = cs.CoreV1().Pods("vbot-sandboxes").Update(context.Background(), podObj, metav1.UpdateOptions{})

	st, err := driver.StatusSandbox(context.Background(), inst.SandboxID)
	if err != nil || st.State != model.RuntimeStateRunning || st.Node != "node-worker-01" || st.PodIP != "10.244.1.23" {
		t.Fatalf("expected running status on node-worker-01 with pod_ip=10.244.1.23, got %+v (err=%v)", st, err)
	}

	// Verify sandbox container env vars (`VBOT_CONTROL_WS`, `VBOT_RUNNER_ID`, `VBOT_RUNNER_TOKEN`)
	envRaw, _ := json.Marshal(podObj.Spec.Containers[0].Env)
	for _, wantEnv := range []string{"VBOT_CONTROL_WS", "VBOT_RUNNER_ID", "VBOT_RUNNER_TOKEN"} {
		if !strings.Contains(string(envRaw), wantEnv) {
			t.Fatalf("expected pod env to include %s, got %s", wantEnv, string(envRaw))
		}
	}

	// Idle hibernation must STOP compute Pod (`StatusStopped`) while keeping the 5Gi Office PVC intact!
	reaped := mgr.ReapExpired(context.Background(), time.Now().Add(15*time.Minute))
	if reaped != 1 {
		t.Fatalf("expected 1 persistent office VM hibernated, got %d", reaped)
	}
	if _, err := cs.CoreV1().Pods("vbot-sandboxes").Get(context.Background(), podName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected compute pod deleted on hibernate, got err=%v", err)
	}
	if _, err := cs.CoreV1().PersistentVolumeClaims("vbot-sandboxes").Get(context.Background(), pvcName, metav1.GetOptions{}); err != nil {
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
	if _, err := cs.CoreV1().Pods("vbot-sandboxes").Get(context.Background(), podName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected pod deleted on release, got err=%v", err)
	}
	if _, err := cs.CoreV1().PersistentVolumeClaims("vbot-sandboxes").Get(context.Background(), pvcName, metav1.GetOptions{}); err != nil {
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

func TestKubernetesDriverBuildPodSchedulingPullSecretsAndReadiness(t *testing.T) {
	cs := fake.NewSimpleClientset()
	driver := kubernetes.NewDriver(kubernetes.Config{
		Clientset:             cs,
		DefaultImage:          "registry.internal/vbot/vbot-sandbox:v0.4.0",
		ImagePullPolicy:       corev1.PullAlways,
		ImagePullSecrets:      []string{"regcred", "ghcr-pull"},
		RuntimeClassName:      "kata",
		NodeSelector:          map[string]string{"workload": "sandbox"},
		Tolerations:           []corev1.Toleration{{Key: "sandbox", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule}},
		CPURequest:            "500m",
		MemoryRequest:         "1Gi",
		EphemeralStorageLimit: "20Gi",
	})
	if err := driver.CheckReady(context.Background()); err != nil {
		t.Fatalf("expected driver ready with fake clientset: %v", err)
	}

	pod := driver.BuildPod(model.SandboxSpec{
		SandboxID:         "vbot-sandbox-alice-u1001",
		OwnerUserID:       "u1001",
		Username:          "alice",
		Persistent:        true,
		ControlPlaneWSURL: "ws://vbot-controld.vbot-system.svc:8787/ws/runner",
	})
	if pod.Namespace != "vbot-sandboxes" {
		t.Fatalf("expected default namespace vbot-sandboxes, got %q", pod.Namespace)
	}
	if pod.Name != "vbot-sandbox-alice-u1001" {
		t.Fatalf("expected pod name vbot-sandbox-alice-u1001, got %q", pod.Name)
	}
	if pod.Spec.Containers[0].Image != "registry.internal/vbot/vbot-sandbox:v0.4.0" {
		t.Fatalf("expected DefaultImage applied, got %q", pod.Spec.Containers[0].Image)
	}
	if pod.Spec.Containers[0].ImagePullPolicy != corev1.PullAlways {
		t.Fatalf("expected PullAlways, got %q", pod.Spec.Containers[0].ImagePullPolicy)
	}
	if len(pod.Spec.ImagePullSecrets) != 2 || pod.Spec.ImagePullSecrets[0].Name != "regcred" {
		t.Fatalf("expected imagePullSecrets injected, got %+v", pod.Spec.ImagePullSecrets)
	}
	if pod.Spec.NodeSelector["workload"] != "sandbox" {
		t.Fatalf("expected nodeSelector injected, got %+v", pod.Spec.NodeSelector)
	}
	if len(pod.Spec.Tolerations) != 1 || pod.Spec.Tolerations[0].Key != "sandbox" {
		t.Fatalf("expected tolerations injected, got %+v", pod.Spec.Tolerations)
	}
	if pod.Spec.Volumes[0].PersistentVolumeClaim == nil || pod.Spec.Volumes[0].PersistentVolumeClaim.ClaimName != "vbot-sandbox-alice-u1001" {
		t.Fatalf("expected PVC claimName vbot-sandbox-alice-u1001, got %+v", pod.Spec.Volumes[0])
	}
}
