package kubernetes

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	defaultSandboxNamespace      = "vbot-sandboxes"
	defaultSandboxImage          = "ghcr.io/curu-labs/vbot-sandbox:latest"
	defaultGitInitImage          = "alpine/git:2.47.2"
	defaultOfficePVCSize         = "5Gi"
	defaultCPURequest            = "250m"
	defaultMemoryRequest         = "512Mi"
	defaultEphemeralStorageLimit = "10Gi"
)

type Config struct {
	Clientset             kubernetes.Interface // Optional pre-built client-go Clientset (e.g. `fake.NewSimpleClientset()` in unit tests)
	KubeconfigPath        string
	APIServerURL          string
	Namespace             string
	BearerToken           string
	CACertPath            string
	DefaultImage          string
	ImagePullPolicy       corev1.PullPolicy
	ImagePullSecrets      []string
	RuntimeClassName      string // e.g. "kata" or "gvisor" for hardware/kernel VM isolation
	NodeSelector          map[string]string
	Tolerations           []corev1.Toleration
	GitInitImage          string
	OfficePVCSize         string // default "5Gi" for persistent lightweight Office VM `/workspace`
	StorageClassName      string
	CPURequest            string
	MemoryRequest         string
	EphemeralStorageLimit string
	HTTPClient            *http.Client
}

// Driver provisions isolated K8s Sandbox Pods (`vbot-runner --mode vm`) via `k8s.io/client-go`
// talking to `kube-apiserver`.
type Driver struct {
	cfg     Config
	client  kubernetes.Interface
	initErr error
}

var (
	_ model.Driver                     = (*Driver)(nil)
	_ model.HibernatableDriver         = (*Driver)(nil)
	_ model.StatusProvider             = (*Driver)(nil)
	_ model.StoragePreservingDestroyer = (*Driver)(nil)
	_ model.ReadinessChecker           = (*Driver)(nil)
)

func NewDriver(cfg Config) *Driver {
	cfg.Namespace = strings.TrimSpace(cfg.Namespace)
	if cfg.Namespace == "" {
		cfg.Namespace = defaultSandboxNamespace
	}
	cfg.DefaultImage = strings.TrimSpace(cfg.DefaultImage)
	if cfg.DefaultImage == "" {
		cfg.DefaultImage = defaultSandboxImage
	}
	if cfg.ImagePullPolicy == "" {
		cfg.ImagePullPolicy = corev1.PullIfNotPresent
	}
	if strings.TrimSpace(cfg.GitInitImage) == "" {
		cfg.GitInitImage = defaultGitInitImage
	}
	if strings.TrimSpace(cfg.OfficePVCSize) == "" {
		cfg.OfficePVCSize = defaultOfficePVCSize
	}
	if strings.TrimSpace(cfg.CPURequest) == "" {
		cfg.CPURequest = defaultCPURequest
	}
	if strings.TrimSpace(cfg.MemoryRequest) == "" {
		cfg.MemoryRequest = defaultMemoryRequest
	}
	if strings.TrimSpace(cfg.EphemeralStorageLimit) == "" {
		cfg.EphemeralStorageLimit = defaultEphemeralStorageLimit
	}

	cs := cfg.Clientset
	var initErr error
	if cs == nil {
		cs, initErr = NewClientset(ClientOptions{
			KubeconfigPath: cfg.KubeconfigPath,
			APIServerURL:   cfg.APIServerURL,
			BearerToken:    cfg.BearerToken,
			CACertPath:     cfg.CACertPath,
			HTTPClient:     cfg.HTTPClient,
		})
	}
	return &Driver{
		cfg:     cfg,
		client:  cs,
		initErr: initErr,
	}
}

func (d *Driver) Name() string {
	return "kubernetes"
}

func (d *Driver) CheckReady(_ context.Context) error {
	_, err := d.ensureClient()
	return err
}

func podNameFor(sandboxID string) string {
	return sandboxID
}

func officePVCName(sandboxID string) string {
	return sandboxID
}

func isQuotaExceededErr(err error) bool {
	if !apierrors.IsForbidden(err) {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "exceeded quota") || strings.Contains(msg, "forbidden: exceeded")
}

func wrapK8sCreateErr(op, name string, err error) error {
	if isQuotaExceededErr(err) {
		return fmt.Errorf("%w: %s %s: %v", model.ErrSandboxQuotaExceeded, op, name, err)
	}
	return fmt.Errorf("%s %s: %w", op, name, err)
}

func parseQuantityOrDefault(raw, fallback string) resource.Quantity {
	s := strings.TrimSpace(raw)
	if s != "" {
		if q, err := resource.ParseQuantity(s); err == nil {
			return q
		}
	}
	return resource.MustParse(fallback)
}

// BuildPod constructs a hardened, PodSecurity-restricted typed `corev1.Pod` for `vbot-runner --mode vm`.
func (d *Driver) BuildPod(spec model.SandboxSpec) *corev1.Pod {
	podName := podNameFor(spec.SandboxID)
	automountSA := false
	nonRoot := true
	allowPrivEsc := false
	uid := int64(1000)

	img := strings.TrimSpace(spec.Image)
	if img == "" {
		img = d.cfg.DefaultImage
	}

	containerSecCtx := &corev1.SecurityContext{
		RunAsNonRoot:             &nonRoot,
		AllowPrivilegeEscalation: &allowPrivEsc,
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
	}

	baseWS := strings.TrimRight(strings.TrimSpace(spec.ControlPlaneWSURL), "/")
	args := []string{
		"--connect", baseWS + "/ws/runner",
		"--runner-id", spec.SandboxID,
		"--workspace", "/workspace",
		"--mode", "vm",
	}
	envList := []corev1.EnvVar{
		{Name: "VBOT_CONTROL_WS", Value: baseWS},
		{Name: "VBOT_RUNNER_ID", Value: spec.SandboxID},
	}
	if spec.DeviceToken != "" {
		args = append(args, "--token", "$(VBOT_RUNNER_TOKEN)")
		envList = append(envList,
			corev1.EnvVar{Name: "VBOT_RUNNER_TOKEN", Value: spec.DeviceToken},
		)
	}

	var initContainers []corev1.Container
	if spec.RepoURL != "" {
		cloneArgs := []string{"clone", "--depth", "1"}
		if spec.GitBranch != "" {
			cloneArgs = append(cloneArgs, "--branch", spec.GitBranch)
		}
		cloneArgs = append(cloneArgs, "--", spec.RepoURL, "/workspace")
		initContainers = append(initContainers, corev1.Container{
			Name:            "git-bootstrap",
			Image:           d.cfg.GitInitImage,
			ImagePullPolicy: d.cfg.ImagePullPolicy,
			Args:            cloneArgs,
			SecurityContext: containerSecCtx.DeepCopy(),
			Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("50m"),
					corev1.ResourceMemory: resource.MustParse("64Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:              resource.MustParse("500m"),
					corev1.ResourceMemory:           resource.MustParse("256Mi"),
					corev1.ResourceEphemeralStorage: resource.MustParse("1Gi"),
				},
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "workspace", MountPath: "/workspace"},
			},
		})
	}

	ephemeralLimit := parseQuantityOrDefault(d.cfg.EphemeralStorageLimit, defaultEphemeralStorageLimit)
	workspaceVolSource := corev1.VolumeSource{
		EmptyDir: &corev1.EmptyDirVolumeSource{
			SizeLimit: &ephemeralLimit,
		},
	}
	if spec.Persistent {
		workspaceVolSource = corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
				ClaimName: officePVCName(spec.SandboxID),
			},
		}
	}

	cpuReq := parseQuantityOrDefault(d.cfg.CPURequest, defaultCPURequest)
	memReq := parseQuantityOrDefault(d.cfg.MemoryRequest, defaultMemoryRequest)
	cpuLimit := parseQuantityOrDefault(spec.CPULimit, "2000m")
	memLimit := parseQuantityOrDefault(spec.MemoryLimit, "4Gi")

	var pullSecrets []corev1.LocalObjectReference
	for _, s := range d.cfg.ImagePullSecrets {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			pullSecrets = append(pullSecrets, corev1.LocalObjectReference{Name: trimmed})
		}
	}

	podSpec := corev1.PodSpec{
		AutomountServiceAccountToken: &automountSA,
		RestartPolicy:                corev1.RestartPolicyNever,
		ImagePullSecrets:             pullSecrets,
		NodeSelector:                 d.cfg.NodeSelector,
		Tolerations:                  d.cfg.Tolerations,
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: &nonRoot,
			RunAsUser:    &uid,
			FSGroup:      &uid,
			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		},
		InitContainers: initContainers,
		Volumes: []corev1.Volume{
			{
				Name:         "workspace",
				VolumeSource: workspaceVolSource,
			},
		},
		Containers: []corev1.Container{
			{
				Name:            "vbot-runner",
				Image:           img,
				ImagePullPolicy: d.cfg.ImagePullPolicy,
				Args:            args,
				Env:             envList,
				WorkingDir:      "/workspace",
				VolumeMounts: []corev1.VolumeMount{
					{Name: "workspace", MountPath: "/workspace"},
				},
				SecurityContext: containerSecCtx,
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    cpuReq,
						corev1.ResourceMemory: memReq,
					},
					Limits: corev1.ResourceList{
						corev1.ResourceCPU:              cpuLimit,
						corev1.ResourceMemory:           memLimit,
						corev1.ResourceEphemeralStorage: ephemeralLimit,
					},
				},
			},
		},
	}
	if rc := strings.TrimSpace(d.cfg.RuntimeClassName); rc != "" {
		podSpec.RuntimeClassName = &rc
	}

	persistentVal := "false"
	if spec.Persistent {
		persistentVal = "true"
	}

	labels := map[string]string{
		"app.kubernetes.io/name":       "vbot-sandbox-vm",
		"app.kubernetes.io/managed-by": "provisionerd",
		"vbot.dev/runner-id":           spec.SandboxID,
		"vbot.dev/persistent":          persistentVal,
		"vbot.dev/owner":               sanitizeK8sLabel(spec.OwnerUserID),
	}
	if strings.TrimSpace(spec.Username) != "" {
		labels["vbot.dev/username"] = sanitizeK8sLabel(spec.Username)
	}

	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: d.cfg.Namespace,
			Labels:    labels,
		},
		Spec: podSpec,
	}
}

func (d *Driver) ensureClient() (kubernetes.Interface, error) {
	if d.client != nil {
		return d.client, nil
	}
	if d.initErr != nil {
		return nil, d.initErr
	}
	return nil, fmt.Errorf("kubernetes client is not initialized")
}

func (d *Driver) ensureOfficePVC(ctx context.Context, cs kubernetes.Interface, spec model.SandboxSpec) error {
	pvcName := officePVCName(spec.SandboxID)
	if _, err := cs.CoreV1().PersistentVolumeClaims(d.cfg.Namespace).Get(ctx, pvcName, metav1.GetOptions{}); err == nil {
		return nil
	} else if !apierrors.IsNotFound(err) {
		return fmt.Errorf("get office pvc %s: %w", pvcName, err)
	}

	pvcLabels := map[string]string{
		"app.kubernetes.io/name":       "vbot-office-pvc",
		"app.kubernetes.io/managed-by": "provisionerd",
		"vbot.dev/runner-id":           spec.SandboxID,
		"vbot.dev/owner":               sanitizeK8sLabel(spec.OwnerUserID),
	}
	if strings.TrimSpace(spec.Username) != "" {
		pvcLabels["vbot.dev/username"] = sanitizeK8sLabel(spec.Username)
	}

	storageQty := parseQuantityOrDefault(d.cfg.OfficePVCSize, defaultOfficePVCSize)
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pvcName,
			Namespace: d.cfg.Namespace,
			Labels:    pvcLabels,
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: storageQty,
				},
			},
		},
	}
	if sc := strings.TrimSpace(d.cfg.StorageClassName); sc != "" {
		pvc.Spec.StorageClassName = &sc
	}

	_, err := cs.CoreV1().PersistentVolumeClaims(d.cfg.Namespace).Create(ctx, pvc, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return wrapK8sCreateErr("create office pvc", pvcName, err)
	}
	return nil
}

func (d *Driver) waitForPodDeleted(ctx context.Context, cs kubernetes.Interface, podName string) error {
	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	backoff := 100 * time.Millisecond
	for {
		_, err := cs.CoreV1().Pods(d.cfg.Namespace).Get(waitCtx, podName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("wait for stale pod %s deletion: %w", podName, err)
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("timed out waiting for stale pod %s deletion: %w", podName, waitCtx.Err())
		case <-time.After(backoff):
			if backoff < time.Second {
				backoff *= 2
			}
		}
	}
}

func (d *Driver) CreateSandbox(ctx context.Context, spec model.SandboxSpec) (_ string, retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/kubernetes").Start(ctx, "k8s.create")
	span.SetAttributes(attribute.String("sandbox_id", spec.SandboxID), attribute.String("k8s.namespace", d.cfg.Namespace))
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	if err := model.ValidateSandboxID(spec.SandboxID); err != nil {
		return "", err
	}
	if err := model.ValidateGitCloneInputs(spec.RepoURL, spec.GitBranch); err != nil {
		return "", err
	}
	cs, err := d.ensureClient()
	if err != nil {
		return "", err
	}
	if spec.Persistent {
		if err := d.ensureOfficePVC(ctx, cs, spec); err != nil {
			return "", err
		}
	}

	pod := d.BuildPod(spec)
	_, err = cs.CoreV1().Pods(d.cfg.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		// Replace exited/stale Pod while keeping PVC intact; wait for old Pod termination to avoid AlreadyExists race.
		slog.WarnContext(ctx, "k8s pod already exists, replacing stale pod", "sandbox_id", spec.SandboxID, "namespace", d.cfg.Namespace, "pod", pod.Name)
		if delErr := d.deletePodOnly(ctx, cs, spec.SandboxID); delErr != nil {
			return "", delErr
		}
		if waitErr := d.waitForPodDeleted(ctx, cs, pod.Name); waitErr != nil {
			return "", waitErr
		}
		_, err = cs.CoreV1().Pods(d.cfg.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	}
	if err != nil {
		slog.ErrorContext(ctx, "k8s pod create failed", "sandbox_id", spec.SandboxID, "namespace", d.cfg.Namespace, "pod", pod.Name, "error", err)
		return "", wrapK8sCreateErr("k8s create pod", pod.Name, err)
	}
	slog.InfoContext(ctx, "k8s pod created", "sandbox_id", spec.SandboxID, "namespace", d.cfg.Namespace, "pod", pod.Name, "persistent", spec.Persistent)
	return "/workspace", nil
}

// StartSandbox implements `model.HibernatableDriver` by recreating the Office VM Pod mounted onto
// the existing persistent Office PVC (`<sandboxID>`).
func (d *Driver) StartSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	spec.Persistent = true
	return d.CreateSandbox(ctx, spec)
}

// StopSandbox implements `model.HibernatableDriver` by deleting only the compute Pod while keeping
// the user's persistent Office PVC (`<sandboxID>`) intact on cluster storage.
func (d *Driver) StopSandbox(ctx context.Context, sandboxID string) (retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/kubernetes").Start(ctx, "k8s.stop")
	span.SetAttributes(attribute.String("sandbox_id", sandboxID), attribute.String("k8s.namespace", d.cfg.Namespace))
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	cs, err := d.ensureClient()
	if err != nil {
		return err
	}
	return d.deletePodOnly(ctx, cs, sandboxID)
}

func (d *Driver) deletePodOnly(ctx context.Context, cs kubernetes.Interface, sandboxID string) error {
	grace := int64(2)
	err := cs.CoreV1().Pods(d.cfg.Namespace).Delete(ctx, podNameFor(sandboxID), metav1.DeleteOptions{
		GracePeriodSeconds: &grace,
	})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("k8s delete pod %s: %w", podNameFor(sandboxID), err)
	}
	return nil
}

// DestroySandbox removes both compute Pod and PVC (default ephemeral behavior).
func (d *Driver) DestroySandbox(ctx context.Context, sandboxID string) error {
	return d.DestroySandboxWithOptions(ctx, sandboxID, true)
}

// DestroySandboxWithOptions implements `model.StoragePreservingDestroyer`:
// when `purgeStorage=false` (persistent user Machine), only the compute Pod is deleted and the PVC is preserved;
// when `purgeStorage=true` (ephemeral sandbox), both Pod and PVC (if any) are deleted.
func (d *Driver) DestroySandboxWithOptions(ctx context.Context, sandboxID string, purgeStorage bool) (retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/kubernetes").Start(ctx, "k8s.destroy")
	span.SetAttributes(
		attribute.String("sandbox_id", sandboxID),
		attribute.String("k8s.namespace", d.cfg.Namespace),
		attribute.Bool("purge_storage", purgeStorage),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	cs, err := d.ensureClient()
	if err != nil {
		return err
	}
	if err := d.deletePodOnly(ctx, cs, sandboxID); err != nil {
		return err
	}
	if purgeStorage {
		pvcErr := cs.CoreV1().PersistentVolumeClaims(d.cfg.Namespace).Delete(ctx, officePVCName(sandboxID), metav1.DeleteOptions{})
		if pvcErr != nil && !apierrors.IsNotFound(pvcErr) {
			return fmt.Errorf("k8s delete pvc %s: %w", officePVCName(sandboxID), pvcErr)
		}
	}
	return nil
}

// StatusSandbox queries `kube-apiserver` via `client-go` for live Pod & PVC state.
func (d *Driver) StatusSandbox(ctx context.Context, sandboxID string) (_ model.RuntimeStatus, retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/kubernetes").Start(ctx, "k8s.status")
	span.SetAttributes(attribute.String("sandbox_id", sandboxID), attribute.String("k8s.namespace", d.cfg.Namespace))
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	cs, err := d.ensureClient()
	if err != nil {
		return model.RuntimeStatus{}, err
	}
	pod, err := cs.CoreV1().Pods(d.cfg.Namespace).Get(ctx, podNameFor(sandboxID), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		// If Pod is absent, check whether a persistent PVC exists -> `stopped` (hibernated) vs `absent`
		if _, pvcErr := cs.CoreV1().PersistentVolumeClaims(d.cfg.Namespace).Get(ctx, officePVCName(sandboxID), metav1.GetOptions{}); pvcErr == nil {
			return model.RuntimeStatus{
				SandboxID:    sandboxID,
				State:        model.RuntimeStateStopped,
				WorkspaceDir: "/workspace",
			}, nil
		}
		return model.RuntimeStatus{
			SandboxID: sandboxID,
			State:     model.RuntimeStateAbsent,
		}, nil
	}
	if err != nil {
		return model.RuntimeStatus{}, fmt.Errorf("k8s get pod %s: %w", podNameFor(sandboxID), err)
	}

	st := model.RuntimeStatus{
		SandboxID:    sandboxID,
		WorkspaceDir: "/workspace",
		Node:         pod.Spec.NodeName,
	}
	switch pod.Status.Phase {
	case corev1.PodRunning:
		st.State = model.RuntimeStateRunning
	case corev1.PodPending:
		st.State = model.RuntimeStateStarting
	case corev1.PodSucceeded:
		st.State = model.RuntimeStateStopped
	case corev1.PodFailed:
		st.State = model.RuntimeStateError
		st.Error = strings.TrimSpace(pod.Status.Reason + " " + pod.Status.Message)
	default:
		// Newly created Pod in fake/real apiserver before controller sets Phase
		st.State = model.RuntimeStateRunning
	}
	return st, nil
}

func sanitizeK8sLabel(val string) string {
	cleaned := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, val)
	cleaned = strings.Trim(cleaned, "-_.")
	if len(cleaned) > 63 {
		cleaned = strings.Trim(cleaned[:63], "-_.")
	}
	if cleaned == "" {
		return "default"
	}
	return cleaned
}
