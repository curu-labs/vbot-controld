package docker_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/docker"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
)

type fakeContainer struct {
	Name       string
	Image      string
	Env        []string
	Binds      []string
	NanoCPUs   int64
	Memory     int64
	Running    bool
	CreateRuns int
	StartRuns  int
}

type fakeDockerDaemon struct {
	mu         sync.Mutex
	containers map[string]*fakeContainer
	volumes    map[string]bool
	pulled     map[string]int
}

func newFakeDockerDaemon() *fakeDockerDaemon {
	return &fakeDockerDaemon{
		containers: make(map[string]*fakeContainer),
		volumes:    make(map[string]bool),
		pulled:     make(map[string]int),
	}
}

func (f *fakeDockerDaemon) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /volumes/create", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"Name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.volumes[req.Name] = true
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Name": req.Name})
	})

	mux.HandleFunc("GET /volumes/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f.mu.Lock()
		ok := f.volumes[name]
		f.mu.Unlock()
		if !ok {
			http.Error(w, "no such volume", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Name": name})
	})

	mux.HandleFunc("DELETE /volumes/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f.mu.Lock()
		_, ok := f.volumes[name]
		delete(f.volumes, name)
		f.mu.Unlock()
		if !ok {
			http.Error(w, "no such volume", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /images/create", func(w http.ResponseWriter, r *http.Request) {
		img := r.URL.Query().Get("fromImage")
		f.mu.Lock()
		f.pulled[img]++
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"Pull complete"}`))
	})

	mux.HandleFunc("POST /containers/create", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		var payload struct {
			Image      string   `json:"Image"`
			Env        []string `json:"Env"`
			HostConfig struct {
				Binds    []string `json:"Binds"`
				NanoCPUs int64    `json:"NanoCPUs"`
				Memory   int64    `json:"Memory"`
			} `json:"HostConfig"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		if _, conflict := f.containers[name]; conflict {
			f.mu.Unlock()
			http.Error(w, "container already exists", http.StatusConflict)
			return
		}
		if strings.Contains(payload.Image, "needs-pull") && f.pulled[payload.Image] == 0 {
			f.mu.Unlock()
			http.Error(w, "No such image", http.StatusNotFound)
			return
		}
		f.containers[name] = &fakeContainer{
			Name:       name,
			Image:      payload.Image,
			Env:        payload.Env,
			Binds:      payload.HostConfig.Binds,
			NanoCPUs:   payload.HostConfig.NanoCPUs,
			Memory:     payload.HostConfig.Memory,
			CreateRuns: 1,
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "cid-" + name})
	})

	mux.HandleFunc("GET /containers/{name}/json", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f.mu.Lock()
		c, ok := f.containers[name]
		if !ok {
			f.mu.Unlock()
			http.Error(w, "no such container", http.StatusNotFound)
			return
		}
		status := "exited"
		if c.Running {
			status = "running"
		}
		resp := map[string]any{
			"Id": "cid-" + name,
			"State": map[string]any{
				"Status":  status,
				"Running": c.Running,
			},
			"Config": map[string]any{
				"Image": c.Image,
				"Env":   c.Env,
			},
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("POST /containers/{name}/start", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f.mu.Lock()
		c, ok := f.containers[name]
		if !ok {
			f.mu.Unlock()
			http.Error(w, "no such container", http.StatusNotFound)
			return
		}
		if c.Running {
			f.mu.Unlock()
			w.WriteHeader(http.StatusNotModified)
			return
		}
		c.Running = true
		c.StartRuns++
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /containers/{name}/stop", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f.mu.Lock()
		c, ok := f.containers[name]
		if !ok {
			f.mu.Unlock()
			http.Error(w, "no such container", http.StatusNotFound)
			return
		}
		c.Running = false
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("DELETE /containers/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f.mu.Lock()
		_, ok := f.containers[name]
		delete(f.containers, name)
		f.mu.Unlock()
		if !ok {
			http.Error(w, "no such container", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	return mux
}

func TestNormalizeCPUsAndMemory(t *testing.T) {
	if got := docker.NormalizeCPUs("1500m"); got != 1_500_000_000 {
		t.Fatalf("NormalizeCPUs(1500m) = %d", got)
	}
	if got := docker.NormalizeCPUs("2"); got != 2_000_000_000 {
		t.Fatalf("NormalizeCPUs(2) = %d", got)
	}
	if got := docker.NormalizeMemory("512Mi"); got != 512<<20 {
		t.Fatalf("NormalizeMemory(512Mi) = %d", got)
	}
	if got := docker.NormalizeMemory("4Gi"); got != 4<<30 {
		t.Fatalf("NormalizeMemory(4Gi) = %d", got)
	}
}

func TestRemoteDockerDriverMultiNodeAffinityFastWakeAndVolumeRetention(t *testing.T) {
	node1 := newFakeDockerDaemon()
	node2 := newFakeDockerDaemon()
	srv1 := httptest.NewServer(node1.Handler())
	defer srv1.Close()
	srv2 := httptest.NewServer(node2.Handler())
	defer srv2.Close()

	// Strip `http://` to verify raw `IP:Port` endpoint support
	ep1 := strings.TrimPrefix(srv1.URL, "http://")
	ep2 := strings.TrimPrefix(srv2.URL, "http://")

	drv := docker.NewDriver(docker.Config{
		Endpoints:    docker.SplitEndpoints(ep1 + ", " + ep2),
		DefaultImage: "ghcr.io/curu-labs/vbot-runner:needs-pull",
	})

	ctx := context.Background()
	spec := model.SandboxSpec{
		SandboxID:         "m-alice-001",
		OrgID:             "org_acme",
		OwnerUserID:       "alice",
		ControlPlaneWSURL: "ws://controld.vbot.svc:8787",
		DeviceToken:       "jwt-token-v1",
		CPULimit:          "1500m",
		MemoryLimit:       "2Gi",
		Persistent:        true,
	}

	ws, err := drv.CreateSandbox(ctx, spec)
	if err != nil || ws != "/workspace" {
		t.Fatalf("CreateSandbox failed: ws=%q err=%v", ws, err)
	}

	st, err := drv.StatusSandbox(ctx, spec.SandboxID)
	if err != nil || st.State != model.RuntimeStateRunning {
		t.Fatalf("expected running state, got %+v err=%v", st, err)
	}
	targetDaemon := node1
	if st.Node == ep2 {
		targetDaemon = node2
	}

	targetDaemon.mu.Lock()
	c := targetDaemon.containers["m-alice-001"]
	hasVol := targetDaemon.volumes["m-alice-001"]
	pulls := targetDaemon.pulled["ghcr.io/curu-labs/vbot-runner:needs-pull"]
	targetDaemon.mu.Unlock()
	if c == nil || !hasVol || pulls != 1 {
		t.Fatalf("expected container + named volume + auto image pull on %s (c=%v vol=%v pulls=%d)", st.Node, c, hasVol, pulls)
	}
	if len(c.Binds) != 1 || c.Binds[0] != "m-alice-001:/workspace" {
		t.Fatalf("expected Named Volume bind m-alice-001:/workspace, got %+v", c.Binds)
	}

	// Stop (hibernate) -> Start with UNCHANGED token reuses existing container without recreating
	if err := drv.StopSandbox(ctx, spec.SandboxID); err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}
	st, _ = drv.StatusSandbox(ctx, spec.SandboxID)
	if st.State != model.RuntimeStateStopped {
		t.Fatalf("expected stopped state, got %+v", st)
	}
	if _, err := drv.StartSandbox(ctx, spec); err != nil {
		t.Fatalf("StartSandbox fast wake: %v", err)
	}
	targetDaemon.mu.Lock()
	startRuns := targetDaemon.containers["m-alice-001"].StartRuns
	targetDaemon.mu.Unlock()
	if startRuns != 2 {
		t.Fatalf("expected existing container started a 2nd time without recreate, got StartRuns=%d", startRuns)
	}

	// Start with a NEW image recreates the container on the new image while keeping the Named Volume intact
	specV2 := spec
	specV2.Image = "registry.local/vbot-sandbox:v2"
	if _, err := drv.StartSandbox(ctx, specV2); err != nil {
		t.Fatalf("StartSandbox image upgrade: %v", err)
	}
	targetDaemon.mu.Lock()
	upgraded := targetDaemon.containers["m-alice-001"]
	hasVolAfterUpgrade := targetDaemon.volumes["m-alice-001"]
	targetDaemon.mu.Unlock()
	if upgraded == nil || upgraded.Image != specV2.Image || upgraded.StartRuns != 1 || !hasVolAfterUpgrade {
		t.Fatalf("expected recreated container with image %q and volume preserved, got container=%+v vol=%v", specV2.Image, upgraded, hasVolAfterUpgrade)
	}

	// Recreate with RepoURL set must remove the existing container first instead of hitting 409 Conflict
	specRepoV3 := specV2
	specRepoV3.Image = "registry.local/vbot-sandbox:v3"
	specRepoV3.RepoURL = "https://github.com/example/repo.git"
	if _, err := drv.CreateSandbox(ctx, specRepoV3); err != nil {
		t.Fatalf("CreateSandbox with RepoURL on existing container: %v", err)
	}
	targetDaemon.mu.Lock()
	recreatedWithRepo := targetDaemon.containers["m-alice-001"]
	targetDaemon.mu.Unlock()
	if recreatedWithRepo == nil || recreatedWithRepo.Image != specRepoV3.Image {
		t.Fatalf("expected recreated container with image %q, got %+v", specRepoV3.Image, recreatedWithRepo)
	}

	// Persistent Destroy (`purgeStorage=false`) removes container but keeps Named Volume `vbot-ws-m-alice-001`
	if err := drv.DestroySandboxWithOptions(ctx, spec.SandboxID, false); err != nil {
		t.Fatalf("DestroySandboxWithOptions(purge=false): %v", err)
	}
	st, err = drv.StatusSandbox(ctx, spec.SandboxID)
	if err != nil || st.State != model.RuntimeStateStopped {
		t.Fatalf("expected stopped status when persistent Named Volume remains, got %+v err=%v", st, err)
	}

	// Ephemeral / explicit purge (`purgeStorage=true`) deletes the Named Volume too -> `absent`
	if err := drv.DestroySandboxWithOptions(ctx, spec.SandboxID, true); err != nil {
		t.Fatalf("DestroySandboxWithOptions(purge=true): %v", err)
	}
	st, err = drv.StatusSandbox(ctx, spec.SandboxID)
	if err != nil || st.State != model.RuntimeStateAbsent {
		t.Fatalf("expected absent status after volume purge, got %+v err=%v", st, err)
	}
}

func TestRemoteDockerDriverMTLSAndHostDirBind(t *testing.T) {
	daemon := newFakeDockerDaemon()
	caPEM, serverCert, clientCertPEM, clientKeyPEM := generateTestMTLS(t)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	tlsSrv := httptest.NewUnstartedServer(daemon.Handler())
	tlsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	certDir := t.TempDir()
	caFile := filepath.Join(certDir, "ca.pem")
	certFile := filepath.Join(certDir, "cert.pem")
	keyFile := filepath.Join(certDir, "key.pem")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	_ = os.WriteFile(certFile, clientCertPEM, 0o600)
	_ = os.WriteFile(keyFile, clientKeyPEM, 0o600)

	// Pass `tcp://127.0.0.1:<port>` — with TLS certs configured, Driver automatically upgrades to mTLS HTTPS
	hostPort := strings.TrimPrefix(tlsSrv.URL, "https://")
	drv := docker.NewDriver(docker.Config{
		Endpoints:      []string{"tcp://" + hostPort},
		HostDir:        "/srv/vbot-workspaces",
		CACertPath:     caFile,
		ClientCertPath: certFile,
		ClientKeyPath:  keyFile,
	})

	ws, err := drv.CreateSandbox(context.Background(), model.SandboxSpec{
		SandboxID:         "vbot-sandbox-mtls-01",
		ControlPlaneWSURL: "ws://controld:8787",
	})
	if err != nil || ws != "/workspace" {
		t.Fatalf("mTLS CreateSandbox failed: ws=%q err=%v", ws, err)
	}

	daemon.mu.Lock()
	c := daemon.containers["vbot-sandbox-mtls-01"]
	daemon.mu.Unlock()
	if c == nil || len(c.Binds) != 1 || c.Binds[0] != "/srv/vbot-workspaces/vbot-sandbox-mtls-01:/workspace" {
		t.Fatalf("expected HostDir bind-mount, got %+v", c)
	}
}

func generateTestMTLS(t *testing.T) (caPEM []byte, serverCert tls.Certificate, clientCertPEM, clientKeyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-docker-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	makeLeaf := func(cn string, isServer bool) ([]byte, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyBytes, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	}

	srvCertPEM, srvKeyPEM := makeLeaf("docker-daemon", true)
	serverCert, err = tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientCertPEM, clientKeyPEM = makeLeaf("provisionerd-client", false)
	return caPEM, serverCert, clientCertPEM, clientKeyPEM
}
