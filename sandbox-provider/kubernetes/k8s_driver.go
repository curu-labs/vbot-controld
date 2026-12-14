package kubernetes

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
)

type Config struct {
	APIServerURL     string
	Namespace        string
	BearerToken      string
	CACertPath       string
	RuntimeClassName string // e.g. "kata" or "gvisor" for hardware/kernel VM isolation
	GitInitImage     string
	OfficePVCSize    string // default "5Gi" for persistent lightweight Office VM `/workspace`
	StorageClassName string
	HTTPClient       *http.Client
}

// Driver provisions isolated K8s Sandbox Pods (`vbot-runner --mode vm`) via CoreV1 REST API
// without pulling in heavy `k8s.io/client-go` dependency trees.
type Driver struct {
	cfg Config
	hc  *http.Client
}

func NewDriver(cfg Config) *Driver {
	if cfg.APIServerURL == "" {
		host := os.Getenv("KUBERNETES_SERVICE_HOST")
		port := os.Getenv("KUBERNETES_SERVICE_PORT")
		if host != "" && port != "" {
			cfg.APIServerURL = fmt.Sprintf("https://%s:%s", host, port)
		} else {
			cfg.APIServerURL = "https://kubernetes.default.svc"
		}
	}
	if cfg.Namespace == "" {
		if nsBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
			cfg.Namespace = strings.TrimSpace(string(nsBytes))
		}
		if cfg.Namespace == "" {
			cfg.Namespace = "vcoder-sandboxes"
		}
	}
	if cfg.BearerToken == "" {
		if tokBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token"); err == nil {
			cfg.BearerToken = strings.TrimSpace(string(tokBytes))
		}
	}
	if cfg.GitInitImage == "" {
		cfg.GitInitImage = "alpine/git:2.47.2"
	}
	if strings.TrimSpace(cfg.OfficePVCSize) == "" {
		cfg.OfficePVCSize = "5Gi"
	}
	if cfg.CACertPath == "" {
		cfg.CACertPath = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if caPEM, err := os.ReadFile(cfg.CACertPath); err == nil && len(caPEM) > 0 {
			pool, perr := x509.SystemCertPool()
			if perr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(caPEM) {
				tlsCfg.RootCAs = pool
			}
		}
		hc = &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}
	return &Driver{cfg: cfg, hc: hc}
}

func (d *Driver) Name() string {
	return "kubernetes"
}

// BuildPodManifest constructs a hardened, tenant-labeled K8s Pod object for `vbot-runner --mode vm`.
func (d *Driver) BuildPodManifest(spec sandboxprovider.SandboxSpec) map[string]any {
	podName := "vcoder-" + spec.SandboxID
	nonRoot := true
	allowPrivEsc := false
	uid := int64(1000)

	args := []string{
		"--connect", spec.ControlPlaneWSURL,
		"--runner-id", spec.SandboxID,
		"--workspace", "/workspace",
		"--mode", "vm",
	}
	envList := []map[string]any{
		{"name": "VCODER_CONTROL_WS", "value": spec.ControlPlaneWSURL},
		{"name": "VCODER_RUNNER_ID", "value": spec.SandboxID},
	}
	if spec.DeviceToken != "" {
		args = append(args, "--token", "$(VCODER_RUNNER_TOKEN)")
		envList = append(envList,
			map[string]any{"name": "VCODER_RUNNER_TOKEN", "value": spec.DeviceToken},
			map[string]any{"name": "VCODER_DEVICE_TOKEN", "value": spec.DeviceToken},
		)
	}

	var initContainers []map[string]any
	if spec.RepoURL != "" {
		cloneArgs := []string{"clone", "--depth", "1"}
		if spec.GitBranch != "" {
			cloneArgs = append(cloneArgs, "--branch", spec.GitBranch)
		}
		cloneArgs = append(cloneArgs, "--", spec.RepoURL, "/workspace")
		initContainers = append(initContainers, map[string]any{
			"name":         "git-bootstrap",
			"image":        d.cfg.GitInitImage,
			"args":         cloneArgs,
			"volumeMounts": []map[string]any{{"name": "workspace", "mountPath": "/workspace"}},
		})
	}

	workspaceVolume := map[string]any{
		"name": "workspace",
		"emptyDir": map[string]any{
			"sizeLimit": "10Gi",
		},
	}
	if spec.Persistent {
		workspaceVolume = map[string]any{
			"name": "workspace",
			"persistentVolumeClaim": map[string]any{
				"claimName": officePVCName(spec.SandboxID),
			},
		}
	}

	podSpec := map[string]any{
		"automountServiceAccountToken": false,
		"restartPolicy":                "Never",
		"securityContext": map[string]any{
			"runAsNonRoot": true,
			"runAsUser":    uid,
			"fsGroup":      uid,
			"seccompProfile": map[string]any{
				"type": "RuntimeDefault",
			},
		},
		"volumes": []map[string]any{workspaceVolume},
		"containers": []map[string]any{
			{
				"name":            "vbot-runner",
				"image":           spec.Image,
				"imagePullPolicy": "IfNotPresent",
				"args":            args,
				"env":             envList,
				"workingDir":      "/workspace",
				"volumeMounts": []map[string]any{
					{"name": "workspace", "mountPath": "/workspace"},
				},
				"securityContext": map[string]any{
					"runAsNonRoot":             nonRoot,
					"allowPrivilegeEscalation": allowPrivEsc,
					"capabilities": map[string]any{
						"drop": []string{"ALL"},
					},
				},
				"resources": map[string]any{
					"requests": map[string]string{
						"cpu":    "250m",
						"memory": "512Mi",
					},
					"limits": map[string]string{
						"cpu":               spec.CPULimit,
						"memory":            spec.MemoryLimit,
						"ephemeral-storage": "10Gi",
					},
				},
			},
		},
	}
	if d.cfg.RuntimeClassName != "" {
		podSpec["runtimeClassName"] = d.cfg.RuntimeClassName
	}
	if len(initContainers) > 0 {
		podSpec["initContainers"] = initContainers
	}

	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      podName,
			"namespace": d.cfg.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/name":       "vcoder-sandbox-vm",
				"app.kubernetes.io/managed-by": "agent-cored",
				"vbot.dev/runner-id":           spec.SandboxID,
				"vbot.dev/org":                 sanitizeK8sLabel(spec.OrgID),
				"vbot.dev/owner":               sanitizeK8sLabel(spec.OwnerUserID),
			},
		},
		"spec": podSpec,
	}
}

func officePVCName(sandboxID string) string {
	return "vcoder-ws-" + sandboxID
}

func (d *Driver) ensureOfficePVC(ctx context.Context, spec sandboxprovider.SandboxSpec) error {
	pvcSpec := map[string]any{
		"accessModes": []string{"ReadWriteOnce"},
		"resources": map[string]any{
			"requests": map[string]string{
				"storage": d.cfg.OfficePVCSize,
			},
		},
	}
	if strings.TrimSpace(d.cfg.StorageClassName) != "" {
		pvcSpec["storageClassName"] = strings.TrimSpace(d.cfg.StorageClassName)
	}
	pvcObj := map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": map[string]any{
			"name":      officePVCName(spec.SandboxID),
			"namespace": d.cfg.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/name":       "vcoder-office-pvc",
				"app.kubernetes.io/managed-by": "agent-cored",
				"vbot.dev/runner-id":           spec.SandboxID,
				"vbot.dev/org":                 sanitizeK8sLabel(spec.OrgID),
				"vbot.dev/owner":               sanitizeK8sLabel(spec.OwnerUserID),
			},
		},
		"spec": pvcSpec,
	}
	rawBody, err := json.Marshal(pvcObj)
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/api/v1/namespaces/%s/persistentvolumeclaims", strings.TrimRight(d.cfg.APIServerURL, "/"), d.cfg.Namespace)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if d.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.BearerToken)
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict || resp.StatusCode < 300 {
		return nil
	}
	errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("k8s create office pvc failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(errBytes)))
}

func (d *Driver) CreateSandbox(ctx context.Context, spec sandboxprovider.SandboxSpec) (string, error) {
	if err := sandboxprovider.ValidateGitCloneInputs(spec.RepoURL, spec.GitBranch); err != nil {
		return "", err
	}
	if spec.Persistent {
		if err := d.ensureOfficePVC(ctx, spec); err != nil {
			return "", err
		}
	}
	manifest := d.BuildPodManifest(spec)
	rawBody, err := json.Marshal(manifest)
	if err != nil {
		return "", err
	}

	endpoint := fmt.Sprintf("%s/api/v1/namespaces/%s/pods", strings.TrimRight(d.cfg.APIServerURL, "/"), d.cfg.Namespace)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if d.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.BearerToken)
	}

	resp, err := d.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		// Replace exited pod when waking persistent Office VM
		_ = d.StopSandbox(ctx, spec.SandboxID)
		req2, rerr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
		if rerr != nil {
			return "", rerr
		}
		req2.Header.Set("Content-Type", "application/json")
		if d.cfg.BearerToken != "" {
			req2.Header.Set("Authorization", "Bearer "+d.cfg.BearerToken)
		}
		resp2, derr := d.hc.Do(req2)
		if derr != nil {
			return "", derr
		}
		defer resp2.Body.Close()
		if resp2.StatusCode >= 300 {
			errBytes, _ := io.ReadAll(io.LimitReader(resp2.Body, 4096))
			return "", fmt.Errorf("k8s recreate pod failed (%d): %s", resp2.StatusCode, strings.TrimSpace(string(errBytes)))
		}
		return "/workspace", nil
	}
	if resp.StatusCode >= 300 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("k8s create pod failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(errBytes)))
	}
	return "/workspace", nil
}

// StopSandbox implements `sandboxprovider.HibernatableDriver` by deleting only the compute Pod while keeping
// the user's persistent `5Gi` Office PVC (`vcoder-ws-<sandboxID>`) intact on cluster storage.
func (d *Driver) StopSandbox(ctx context.Context, sandboxID string) error {
	return d.deletePodOnly(ctx, sandboxID)
}

// StartSandbox implements `sandboxprovider.HibernatableDriver` by recreating the Office VM Pod mounted onto
// the existing persistent Office PVC (`vcoder-ws-<sandboxID>`).
func (d *Driver) StartSandbox(ctx context.Context, spec sandboxprovider.SandboxSpec) (string, error) {
	spec.Persistent = true
	return d.CreateSandbox(ctx, spec)
}

func (d *Driver) deletePodOnly(ctx context.Context, sandboxID string) error {
	podName := "vcoder-" + sandboxID
	endpoint := fmt.Sprintf(
		"%s/api/v1/namespaces/%s/pods/%s?gracePeriodSeconds=2",
		strings.TrimRight(d.cfg.APIServerURL, "/"),
		d.cfg.Namespace,
		podName,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	if d.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.BearerToken)
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("k8s delete pod %s returned %d", podName, resp.StatusCode)
}

func (d *Driver) DestroySandbox(ctx context.Context, sandboxID string) error {
	if err := d.deletePodOnly(ctx, sandboxID); err != nil {
		return err
	}
	pvcEndpoint := fmt.Sprintf(
		"%s/api/v1/namespaces/%s/persistentvolumeclaims/%s",
		strings.TrimRight(d.cfg.APIServerURL, "/"),
		d.cfg.Namespace,
		officePVCName(sandboxID),
	)
	if req, err := http.NewRequestWithContext(ctx, http.MethodDelete, pvcEndpoint, nil); err == nil {
		if d.cfg.BearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+d.cfg.BearerToken)
		}
		if resp, derr := d.hc.Do(req); derr == nil {
			_ = resp.Body.Close()
		}
	}
	return nil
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
