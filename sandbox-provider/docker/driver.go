package docker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// Config configures the remote Docker Engine TCP/HTTPS API Driver.
// `Endpoints` accepts one or more remote Docker daemon addresses (`ip:port`, `tcp://ip:port`, `http://ip:port`, `https://ip:port`, or `unix:///...`).
type Config struct {
	Endpoints      []string // Remote Docker Engine endpoints (e.g. `10.0.1.11:2376`, `tcp://10.0.1.12:2375`)
	HostDir        string   // Optional remote host base directory bind-mounted to `/workspace`; empty uses Named Volume `vbot-ws-<id>`
	DefaultImage   string   // Fallback container image when `SandboxSpec.Image` is empty
	CACertPath     string   // Optional PEM CA certificate for Docker Engine TLS/mTLS
	ClientCertPath string   // Optional PEM client certificate for Docker Engine mTLS
	ClientKeyPath  string   // Optional PEM client private key for Docker Engine mTLS
	TLSSkipVerify  bool     // Optional skip TLS server verification (dev/test only)
	HTTPClient     *http.Client
	Timeout        time.Duration
}

type dockerEndpoint struct {
	raw     string
	baseURL string
	client  *http.Client
}

// Driver manages sandbox containers and persistent volumes by talking directly to one or more
// remote Docker Engine TCP `IP:Port` HTTP/HTTPS endpoints (no local `docker` CLI dependency).
type Driver struct {
	cfg       Config
	endpoints []dockerEndpoint
	initErr   error
}

var (
	_ model.Driver                     = (*Driver)(nil)
	_ model.HibernatableDriver         = (*Driver)(nil)
	_ model.StatusProvider             = (*Driver)(nil)
	_ model.StoragePreservingDestroyer = (*Driver)(nil)
)

// SplitEndpoints splits a comma- or whitespace-delimited `DOCKER_HOSTS` string into endpoint entries.
func SplitEndpoints(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	}) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func NewDriver(cfg Config) *Driver {
	if strings.TrimSpace(cfg.DefaultImage) == "" {
		cfg.DefaultImage = "ghcr.io/curu-labs/vbot-sandbox:latest"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	tlsCfg, tlsErr := buildTLSConfig(cfg)
	var endpoints []dockerEndpoint
	var initErr error
	if tlsErr != nil {
		initErr = tlsErr
	} else {
		for _, raw := range cfg.Endpoints {
			ep, err := parseEndpoint(raw, tlsCfg, cfg.HTTPClient, timeout)
			if err != nil {
				initErr = err
				break
			}
			endpoints = append(endpoints, ep)
		}
		if initErr == nil && len(endpoints) == 0 {
			initErr = errors.New("docker driver requires at least one remote endpoint (e.g. 10.0.0.10:2375)")
		}
	}

	return &Driver{
		cfg:       cfg,
		endpoints: endpoints,
		initErr:   initErr,
	}
}

func buildTLSConfig(cfg Config) (*tls.Config, error) {
	caPath := strings.TrimSpace(cfg.CACertPath)
	certPath := strings.TrimSpace(cfg.ClientCertPath)
	keyPath := strings.TrimSpace(cfg.ClientKeyPath)
	if caPath == "" && certPath == "" && keyPath == "" && !cfg.TLSSkipVerify {
		return nil, nil
	}

	tcfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.TLSSkipVerify,
	}
	if caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read docker CA cert %s: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid PEM in docker CA cert %s", caPath)
		}
		tcfg.RootCAs = pool
	}
	if certPath != "" || keyPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load docker client keypair (%s, %s): %w", certPath, keyPath, err)
		}
		tcfg.Certificates = []tls.Certificate{cert}
	}
	return tcfg, nil
}

func parseEndpoint(raw string, tlsCfg *tls.Config, overrideClient *http.Client, timeout time.Duration) (dockerEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return dockerEndpoint{}, errors.New("empty docker endpoint")
	}

	if strings.HasPrefix(trimmed, "unix://") {
		sockPath := strings.TrimPrefix(trimmed, "unix://")
		if overrideClient != nil {
			return dockerEndpoint{raw: trimmed, baseURL: "http://docker", client: overrideClient}, nil
		}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		}
		return dockerEndpoint{
			raw:     trimmed,
			baseURL: "http://docker",
			client:  &http.Client{Transport: telemetry.NewHTTPTransport(tr), Timeout: timeout},
		}, nil
	}

	normalized := trimmed
	defaultScheme := "http"
	if tlsCfg != nil {
		defaultScheme = "https"
	}
	if strings.HasPrefix(normalized, "tcp://") {
		normalized = defaultScheme + "://" + strings.TrimPrefix(normalized, "tcp://")
	} else if !strings.Contains(normalized, "://") {
		normalized = defaultScheme + "://" + normalized
	}

	u, err := url.Parse(normalized)
	if err != nil || u.Host == "" {
		return dockerEndpoint{}, fmt.Errorf("invalid docker endpoint %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return dockerEndpoint{}, fmt.Errorf("unsupported docker endpoint scheme %q in %q", u.Scheme, raw)
	}

	hc := overrideClient
	if hc == nil {
		tr := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
		}
		if u.Scheme == "https" && tlsCfg != nil {
			tr.TLSClientConfig = tlsCfg.Clone()
		}
		hc = &http.Client{
			Transport: telemetry.NewHTTPTransport(tr),
			Timeout:   timeout,
		}
	}

	baseURL := strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	return dockerEndpoint{
		raw:     trimmed,
		baseURL: baseURL,
		client:  hc,
	}, nil
}

func (d *Driver) Name() string {
	return "docker"
}

func containerNameFor(sandboxID string) string {
	return sandboxID
}

func volumeNameFor(sandboxID string) string {
	return sandboxID
}

// NormalizeCPUs converts K8s-style CPU strings (e.g. `2000m`, `1.5`, `2`) into Docker `NanoCPUs` (`1e9` = 1 core).
func NormalizeCPUs(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 2_000_000_000
	}
	if strings.HasSuffix(s, "m") {
		if milli, err := strconv.ParseFloat(strings.TrimSuffix(s, "m"), 64); err == nil && milli > 0 {
			return int64(milli * 1_000_000)
		}
		return 2_000_000_000
	}
	if cores, err := strconv.ParseFloat(s, 64); err == nil && cores > 0 {
		return int64(cores * 1_000_000_000)
	}
	return 2_000_000_000
}

// NormalizeMemory converts K8s/Docker memory strings (e.g. `4Gi`, `512Mi`, `2g`, `512m`) into bytes.
func NormalizeMemory(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 4 << 30
	}
	type suffixMul struct {
		suf string
		mul int64
	}
	for _, sm := range []suffixMul{
		{"Gi", 1 << 30},
		{"Mi", 1 << 20},
		{"Ki", 1 << 10},
		{"G", 1_000_000_000},
		{"M", 1_000_000},
		{"K", 1_000},
		{"g", 1 << 30},
		{"m", 1 << 20},
		{"k", 1 << 10},
	} {
		if strings.HasSuffix(s, sm.suf) {
			num := strings.TrimSpace(strings.TrimSuffix(s, sm.suf))
			if v, err := strconv.ParseFloat(num, 64); err == nil && v > 0 {
				return int64(v * float64(sm.mul))
			}
			return 4 << 30
		}
	}
	if b, err := strconv.ParseInt(s, 10, 64); err == nil && b > 0 {
		return b
	}
	return 4 << 30
}

func (d *Driver) ready() error {
	if d.initErr != nil {
		return d.initErr
	}
	if len(d.endpoints) == 0 {
		return errors.New("no docker endpoints configured")
	}
	return nil
}

// hashEndpoint deterministically maps a `sandboxID` to one Docker node so Named Volumes stay node-affine across restarts.
func (d *Driver) hashEndpoint(sandboxID string) dockerEndpoint {
	if len(d.endpoints) == 1 {
		return d.endpoints[0]
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(sandboxID))
	idx := int(h.Sum32() % uint32(len(d.endpoints)))
	return d.endpoints[idx]
}

type inspectResponse struct {
	ID    string `json:"Id"`
	State struct {
		Status  string `json:"Status"`
		Running bool   `json:"Running"`
		Error   string `json:"Error"`
	} `json:"State"`
	Config struct {
		Image  string            `json:"Image"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
}

func (d *Driver) inspectOn(ctx context.Context, ep dockerEndpoint, sandboxID string) (*inspectResponse, bool, error) {
	var info inspectResponse
	code, err := d.doJSON(ctx, ep, http.MethodGet, "/containers/"+url.PathEscape(containerNameFor(sandboxID))+"/json", nil, &info)
	if code == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &info, true, nil
}

// locateSandbox probes all configured Docker nodes for an existing container first;
// if absent everywhere, it returns the consistent-hash target node for `sandboxID`.
func (d *Driver) locateSandbox(ctx context.Context, sandboxID string) (dockerEndpoint, *inspectResponse, bool, error) {
	preferred := d.hashEndpoint(sandboxID)
	if info, found, err := d.inspectOn(ctx, preferred, sandboxID); err != nil {
		return preferred, nil, false, err
	} else if found {
		return preferred, info, true, nil
	}
	for _, ep := range d.endpoints {
		if ep.raw == preferred.raw {
			continue
		}
		info, found, err := d.inspectOn(ctx, ep, sandboxID)
		if err != nil {
			continue
		}
		if found {
			return ep, info, true, nil
		}
	}
	return preferred, nil, false, nil
}

func (d *Driver) volumeExistsOn(ctx context.Context, ep dockerEndpoint, sandboxID string) bool {
	code, err := d.doJSON(ctx, ep, http.MethodGet, "/volumes/"+url.PathEscape(volumeNameFor(sandboxID)), nil, nil)
	return err == nil && code == http.StatusOK
}

func envValue(envs []string, key string) string {
	prefix := key + "="
	for _, e := range envs {
		if strings.HasPrefix(e, prefix) {
			return strings.TrimPrefix(e, prefix)
		}
	}
	return ""
}

type containerCreatePayload struct {
	Image      string            `json:"Image"`
	Cmd        []string          `json:"Cmd,omitempty"`
	Env        []string          `json:"Env,omitempty"`
	WorkingDir string            `json:"WorkingDir,omitempty"`
	Labels     map[string]string `json:"Labels,omitempty"`
	HostConfig struct {
		Binds         []string      `json:"Binds,omitempty"`
		NanoCPUs      int64         `json:"NanoCPUs,omitempty"`
		Memory        int64         `json:"Memory,omitempty"`
		CapDrop       []string      `json:"CapDrop,omitempty"`
		SecurityOpt   []string      `json:"SecurityOpt,omitempty"`
		RestartPolicy restartPolicy `json:"RestartPolicy"`
	} `json:"HostConfig"`
}

type restartPolicy struct {
	Name string `json:"Name"`
}

func (d *Driver) buildContainerPayload(spec model.SandboxSpec) containerCreatePayload {
	img := strings.TrimSpace(spec.Image)
	if img == "" {
		img = d.cfg.DefaultImage
	}

	baseWS := strings.TrimRight(strings.TrimSpace(spec.ControlPlaneWSURL), "/")
	cmd := []string{
		"--connect", baseWS + "/ws/runner",
		"--runner-id", spec.SandboxID,
		"--workspace", "/workspace",
		"--mode", "vm",
	}
	envs := []string{
		"VBOT_CONTROL_WS=" + baseWS,
		"VBOT_RUNNER_ID=" + spec.SandboxID,
	}
	if spec.DeviceToken != "" {
		cmd = append(cmd, "--token", spec.DeviceToken)
		envs = append(envs, "VBOT_RUNNER_TOKEN="+spec.DeviceToken)
	}
	if spec.RepoURL != "" {
		envs = append(envs, "VBOT_GIT_REPO="+spec.RepoURL)
	}
	if spec.GitBranch != "" {
		envs = append(envs, "VBOT_GIT_BRANCH="+spec.GitBranch)
	}

	mountSource := volumeNameFor(spec.SandboxID)
	if hostBase := strings.TrimSpace(d.cfg.HostDir); hostBase != "" {
		mountSource = filepath.Join(hostBase, spec.SandboxID)
	}

	persistentLabel := "false"
	if spec.Persistent {
		persistentLabel = "true"
	}

	var p containerCreatePayload
	p.Image = img
	p.Cmd = cmd
	p.Env = envs
	p.WorkingDir = "/workspace"
	p.Labels = map[string]string{
		"app.kubernetes.io/managed-by": "provisionerd",
		"vbot.dev/runner-id":           spec.SandboxID,
		"vbot.dev/persistent":          persistentLabel,
		"vbot.dev/owner":               spec.OwnerUserID,
	}
	if strings.TrimSpace(spec.Username) != "" {
		p.Labels["vbot.dev/username"] = spec.Username
	}
	p.HostConfig.Binds = []string{mountSource + ":/workspace"}
	p.HostConfig.NanoCPUs = NormalizeCPUs(spec.CPULimit)
	p.HostConfig.Memory = NormalizeMemory(spec.MemoryLimit)
	p.HostConfig.CapDrop = []string{"ALL"}
	p.HostConfig.SecurityOpt = []string{"no-new-privileges"}
	if spec.Persistent {
		p.HostConfig.RestartPolicy = restartPolicy{Name: "unless-stopped"}
	} else {
		p.HostConfig.RestartPolicy = restartPolicy{Name: "no"}
	}
	return p
}

func (d *Driver) ensureNamedVolume(ctx context.Context, ep dockerEndpoint, spec model.SandboxSpec) error {
	if strings.TrimSpace(d.cfg.HostDir) != "" {
		return nil
	}
	volLabels := map[string]string{
		"app.kubernetes.io/managed-by": "provisionerd",
		"vbot.dev/runner-id":           spec.SandboxID,
		"vbot.dev/owner":               spec.OwnerUserID,
	}
	if strings.TrimSpace(spec.Username) != "" {
		volLabels["vbot.dev/username"] = spec.Username
	}
	volReq := map[string]any{
		"Name":   volumeNameFor(spec.SandboxID),
		"Labels": volLabels,
	}
	_, err := d.doJSON(ctx, ep, http.MethodPost, "/volumes/create", volReq, nil)
	return err
}

func (d *Driver) pullImage(ctx context.Context, ep dockerEndpoint, img string) error {
	q := url.Values{"fromImage": {img}}
	_, err := d.doJSON(ctx, ep, http.MethodPost, "/images/create?"+q.Encode(), nil, nil)
	return err
}

func (d *Driver) containerMatchesSpec(existing *inspectResponse, spec model.SandboxSpec) bool {
	baseWS := strings.TrimRight(strings.TrimSpace(spec.ControlPlaneWSURL), "/")
	targetImage := strings.TrimSpace(spec.Image)
	if targetImage == "" {
		targetImage = d.cfg.DefaultImage
	}
	sameToken := spec.DeviceToken == "" || envValue(existing.Config.Env, "VBOT_RUNNER_TOKEN") == spec.DeviceToken
	sameWS := baseWS == "" || envValue(existing.Config.Env, "VBOT_CONTROL_WS") == baseWS
	sameImage := targetImage == "" || strings.TrimSpace(existing.Config.Image) == targetImage
	return sameToken && sameWS && sameImage
}

func (d *Driver) CreateSandbox(ctx context.Context, spec model.SandboxSpec) (_ string, retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/docker").Start(ctx, "docker.create")
	span.SetAttributes(attribute.String("sandbox_id", spec.SandboxID))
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
	if err := d.ready(); err != nil {
		return "", err
	}

	ep, existing, found, err := d.locateSandbox(ctx, spec.SandboxID)
	if err != nil {
		return "", err
	}

	// Fast path: if container already exists and its image, device token & WS URL match, ensure it's started without recreating
	if found {
		if spec.RepoURL == "" && d.containerMatchesSpec(existing, spec) {
			if existing.State.Running {
				return "/workspace", nil
			}
			if err := d.startContainerOn(ctx, ep, spec.SandboxID); err == nil {
				return "/workspace", nil
			}
		}
		_ = d.removeContainerOn(ctx, ep, spec.SandboxID)
	}

	if err := d.ensureNamedVolume(ctx, ep, spec); err != nil {
		return "", fmt.Errorf("docker create volume %s on %s: %w", volumeNameFor(spec.SandboxID), ep.raw, err)
	}

	payload := d.buildContainerPayload(spec)
	nameQuery := url.Values{"name": {containerNameFor(spec.SandboxID)}}
	code, createErr := d.doJSON(ctx, ep, http.MethodPost, "/containers/create?"+nameQuery.Encode(), payload, nil)
	if code == http.StatusNotFound {
		// Remote node lacks the image locally -> pull and retry once
		slog.InfoContext(ctx, "docker pulling missing image", "sandbox_id", spec.SandboxID, "endpoint", ep.raw, "image", payload.Image)
		if pullErr := d.pullImage(ctx, ep, payload.Image); pullErr != nil {
			slog.ErrorContext(ctx, "docker pull image failed", "sandbox_id", spec.SandboxID, "endpoint", ep.raw, "image", payload.Image, "error", pullErr)
			return "", fmt.Errorf("docker pull image %s on %s: %w", payload.Image, ep.raw, pullErr)
		}
		_, createErr = d.doJSON(ctx, ep, http.MethodPost, "/containers/create?"+nameQuery.Encode(), payload, nil)
	}
	if createErr != nil {
		slog.ErrorContext(ctx, "docker create container failed", "sandbox_id", spec.SandboxID, "endpoint", ep.raw, "error", createErr)
		return "", fmt.Errorf("docker create container %s on %s: %w", containerNameFor(spec.SandboxID), ep.raw, createErr)
	}

	if err := d.startContainerOn(ctx, ep, spec.SandboxID); err != nil {
		slog.ErrorContext(ctx, "docker start container failed", "sandbox_id", spec.SandboxID, "endpoint", ep.raw, "error", err)
		return "", err
	}
	slog.InfoContext(ctx, "docker container created and started", "sandbox_id", spec.SandboxID, "endpoint", ep.raw, "persistent", spec.Persistent)
	return "/workspace", nil
}

// StartSandbox implements `model.HibernatableDriver`:
// if the stopped container exists on a Docker node and its token matches, `POST /containers/{name}/start` is used directly;
// if the token rotated or only the persistent Named Volume remains, the container is recreated attached to `vbot-ws-<id>`.
func (d *Driver) StartSandbox(ctx context.Context, spec model.SandboxSpec) (_ string, retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/docker").Start(ctx, "docker.start")
	span.SetAttributes(attribute.String("sandbox_id", spec.SandboxID))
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
	if err := d.ready(); err != nil {
		return "", err
	}
	spec.Persistent = true

	ep, existing, found, err := d.locateSandbox(ctx, spec.SandboxID)
	if err != nil {
		return "", err
	}
	if found && d.containerMatchesSpec(existing, spec) {
		if existing.State.Running {
			return "/workspace", nil
		}
		if err := d.startContainerOn(ctx, ep, spec.SandboxID); err != nil {
			return "", err
		}
		return "/workspace", nil
	}
	if strings.TrimSpace(spec.ControlPlaneWSURL) == "" && !found {
		return "", model.ErrRuntimeAbsent
	}
	return d.CreateSandbox(ctx, spec)
}

func (d *Driver) startContainerOn(ctx context.Context, ep dockerEndpoint, sandboxID string) error {
	code, err := d.doJSON(ctx, ep, http.MethodPost, "/containers/"+url.PathEscape(containerNameFor(sandboxID))+"/start", nil, nil)
	// Docker returns 304 Not Modified when container is already running
	if code == http.StatusNotModified {
		return nil
	}
	if err != nil {
		return fmt.Errorf("docker start container %s on %s: %w", containerNameFor(sandboxID), ep.raw, err)
	}
	return nil
}

// StopSandbox stops the running container (`POST /containers/{name}/stop?t=5`) while keeping the container & Named Volume intact.
func (d *Driver) StopSandbox(ctx context.Context, sandboxID string) (retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/docker").Start(ctx, "docker.stop")
	span.SetAttributes(attribute.String("sandbox_id", sandboxID))
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	if err := model.ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	if err := d.ready(); err != nil {
		return err
	}
	ep, _, found, err := d.locateSandbox(ctx, sandboxID)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	code, stopErr := d.doJSON(ctx, ep, http.MethodPost, "/containers/"+url.PathEscape(containerNameFor(sandboxID))+"/stop?t=5", nil, nil)
	if code == http.StatusNotModified || code == http.StatusNotFound {
		return nil
	}
	if stopErr != nil {
		return fmt.Errorf("docker stop container %s on %s: %w", containerNameFor(sandboxID), ep.raw, stopErr)
	}
	return nil
}

// DestroySandbox removes both the container and its Named Volume (ephemeral default).
func (d *Driver) DestroySandbox(ctx context.Context, sandboxID string) error {
	return d.DestroySandboxWithOptions(ctx, sandboxID, true)
}

// DestroySandboxWithOptions implements `model.StoragePreservingDestroyer`:
// when `purgeStorage=false` (persistent user Machine), only the container is deleted and `vbot-ws-<id>` is preserved;
// when `purgeStorage=true` (ephemeral sandbox), both container and `vbot-ws-<id>` Named Volume are deleted.
func (d *Driver) DestroySandboxWithOptions(ctx context.Context, sandboxID string, purgeStorage bool) (retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/docker").Start(ctx, "docker.destroy")
	span.SetAttributes(attribute.String("sandbox_id", sandboxID), attribute.Bool("purge_storage", purgeStorage))
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	if err := model.ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	if err := d.ready(); err != nil {
		return err
	}
	ep, _, found, err := d.locateSandbox(ctx, sandboxID)
	if err != nil {
		return err
	}
	if found {
		if err := d.removeContainerOn(ctx, ep, sandboxID); err != nil {
			return err
		}
	}
	if purgeStorage && strings.TrimSpace(d.cfg.HostDir) == "" {
		code, volErr := d.doJSON(ctx, ep, http.MethodDelete, "/volumes/"+url.PathEscape(volumeNameFor(sandboxID)), nil, nil)
		if volErr != nil && code != http.StatusNotFound {
			return fmt.Errorf("docker delete volume %s on %s: %w", volumeNameFor(sandboxID), ep.raw, volErr)
		}
	}
	return nil
}

func (d *Driver) removeContainerOn(ctx context.Context, ep dockerEndpoint, sandboxID string) error {
	code, err := d.doJSON(ctx, ep, http.MethodDelete, "/containers/"+url.PathEscape(containerNameFor(sandboxID))+"?force=1", nil, nil)
	if code == http.StatusNotFound {
		return nil
	}
	if err != nil {
		return fmt.Errorf("docker remove container %s on %s: %w", containerNameFor(sandboxID), ep.raw, err)
	}
	return nil
}

// StatusSandbox queries the remote Docker Engine API for live container & volume state.
func (d *Driver) StatusSandbox(ctx context.Context, sandboxID string) (_ model.RuntimeStatus, retErr error) {
	ctx, span := telemetry.Tracer("sandbox-provider/docker").Start(ctx, "docker.status")
	span.SetAttributes(attribute.String("sandbox_id", sandboxID))
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	if err := model.ValidateSandboxID(sandboxID); err != nil {
		return model.RuntimeStatus{}, err
	}
	if err := d.ready(); err != nil {
		return model.RuntimeStatus{}, err
	}
	ep, info, found, err := d.locateSandbox(ctx, sandboxID)
	if err != nil {
		return model.RuntimeStatus{}, err
	}
	if !found {
		if strings.TrimSpace(d.cfg.HostDir) == "" && d.volumeExistsOn(ctx, ep, sandboxID) {
			return model.RuntimeStatus{
				SandboxID:    sandboxID,
				State:        model.RuntimeStateStopped,
				WorkspaceDir: "/workspace",
				Node:         ep.raw,
			}, nil
		}
		return model.RuntimeStatus{
			SandboxID: sandboxID,
			State:     model.RuntimeStateAbsent,
		}, nil
	}

	st := model.RuntimeStatus{
		SandboxID:    sandboxID,
		WorkspaceDir: "/workspace",
		Node:         ep.raw,
	}
	switch strings.ToLower(info.State.Status) {
	case "running":
		st.State = model.RuntimeStateRunning
	case "created", "restarting":
		st.State = model.RuntimeStateStarting
	case "dead":
		st.State = model.RuntimeStateError
		st.Error = info.State.Error
	default:
		// exited / paused / removing
		if info.State.Error != "" {
			st.State = model.RuntimeStateError
			st.Error = info.State.Error
		} else {
			st.State = model.RuntimeStateStopped
		}
	}
	return st, nil
}

func (d *Driver) doJSON(ctx context.Context, ep dockerEndpoint, method, path string, payload any, out any) (int, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, ep.baseURL+path, body)
	if err != nil {
		return 0, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := ep.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
			return resp.StatusCode, err
		}
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	return resp.StatusCode, nil
}
