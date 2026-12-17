package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	providerhttp "github.com/curu-labs/vbot-controld/sandbox-provider/api/http"
	"github.com/curu-labs/vbot-controld/sandbox-provider/docker"
	"github.com/curu-labs/vbot-controld/sandbox-provider/kubernetes"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/telemetry"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func main() {
	addr := flag.String("addr", envOrDefault("PROVISIONER_ADDR", ":8795"), "HTTP listen address for provisionerd")
	token := flag.String("token", os.Getenv("PROVISIONER_TOKEN"), "Mandatory shared Bearer secret between controld and provisionerd")
	driverKind := flag.String("driver", envOrDefault("PROVISIONER_DRIVER", "k8s"), "Sandbox compute backend channel: k8s | docker")
	defaultImage := flag.String("image", envOrDefault("VBOT_MACHINE_IMAGE", "ghcr.io/curu-labs/vbot-sandbox:latest"), "Default sandbox container image")

	// Channel 1: Kubernetes Pod + PVC via client-go
	k8sKubeconfig := flag.String("kubeconfig", os.Getenv("KUBECONFIG"), "Optional kubeconfig path (defaults to in-cluster ServiceAccount)")
	k8sAPIServer := flag.String("k8s-apiserver", os.Getenv("K8S_APISERVER_URL"), "Optional explicit kube-apiserver URL")
	k8sNamespace := flag.String("k8s-ns", os.Getenv("SANDBOX_K8S_NS"), "Kubernetes namespace for sandbox Pods and Office PVCs")
	k8sRuntimeClass := flag.String("k8s-runtime-class", os.Getenv("SANDBOX_RUNTIME_CLASS"), "Optional K8s RuntimeClassName (e.g. kata | gvisor)")
	k8sStorageClass := flag.String("k8s-storage-class", os.Getenv("SANDBOX_STORAGE_CLASS"), "Optional K8s StorageClassName for persistent Office PVCs")
	k8sPVCSize := flag.String("k8s-pvc-size", envOrDefault("SANDBOX_PVC_SIZE", "5Gi"), "Persistent Office PVC size")

	// Channel 2: Remote Docker Engine TCP IP:Port pool
	dockerHosts := flag.String("docker-hosts", envOrDefault("DOCKER_HOSTS", os.Getenv("DOCKER_HOST")), "Comma-separated remote Docker Engine IP:Port endpoints (e.g. 10.0.1.11:2376,10.0.1.12:2376)")
	dockerHostDir := flag.String("docker-host-dir", os.Getenv("DOCKER_HOST_DIR"), "Optional remote host directory bind-mounted to /workspace (empty uses Named Volume vbot-ws-<id>)")
	dockerCACert := flag.String("docker-ca-cert", os.Getenv("DOCKER_CA_CERT"), "Optional PEM CA certificate for Docker Engine TLS/mTLS")
	dockerClientCert := flag.String("docker-client-cert", os.Getenv("DOCKER_CLIENT_CERT"), "Optional PEM client certificate for Docker Engine mTLS")
	dockerClientKey := flag.String("docker-client-key", os.Getenv("DOCKER_CLIENT_KEY"), "Optional PEM client private key for Docker Engine mTLS")
	dockerTLSSkipVerify := flag.Bool("docker-tls-skip-verify", envBool("DOCKER_TLS_SKIP_VERIFY"), "Skip TLS server verification for remote Docker endpoints (dev/testing only)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownTelemetry, err := telemetry.Init(ctx, telemetry.ConfigFromEnv("provisionerd"))
	if err != nil {
		slog.Error("init telemetry failed", "error", err)
		os.Exit(1)
	}

	var drv providermodel.Driver
	switch strings.ToLower(strings.TrimSpace(*driverKind)) {
	case "k8s", "kubernetes":
		drv = kubernetes.NewDriver(kubernetes.Config{
			KubeconfigPath:   *k8sKubeconfig,
			APIServerURL:     *k8sAPIServer,
			Namespace:        *k8sNamespace,
			RuntimeClassName: *k8sRuntimeClass,
			StorageClassName: *k8sStorageClass,
			OfficePVCSize:    *k8sPVCSize,
		})
	case "docker":
		drv = docker.NewDriver(docker.Config{
			Endpoints:      docker.SplitEndpoints(*dockerHosts),
			HostDir:        *dockerHostDir,
			DefaultImage:   *defaultImage,
			CACertPath:     *dockerCACert,
			ClientCertPath: *dockerClientCert,
			ClientKeyPath:  *dockerClientKey,
			TLSSkipVerify:  *dockerTLSSkipVerify,
		})
	default:
		slog.Error("unsupported driver", "driver", *driverKind, "want", "k8s or docker")
		os.Exit(1)
	}

	srv, err := providerhttp.NewServer(providerhttp.ServerConfig{
		Token:     *token,
		Driver:    drv,
		AccessLog: true,
	})
	if err != nil {
		slog.Error("provisionerd init error", "error", err)
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	slog.Info("provisionerd listening", "addr", *addr, "driver", drv.Name(), "image", *defaultImage)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("provisionerd server exited", "error", err)
		os.Exit(1)
	}
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	_ = shutdownTelemetry(flushCtx)
	slog.Info("provisionerd shutdown complete")
}
