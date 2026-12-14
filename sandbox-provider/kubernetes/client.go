package kubernetes

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// ClientOptions configures construction of a standard `k8s.io/client-go` Clientset
// targeting `kube-apiserver` (in-cluster ServiceAccount, explicit kubeconfig, or explicit REST endpoint).
type ClientOptions struct {
	KubeconfigPath string
	APIServerURL   string
	BearerToken    string
	CACertPath     string
	HTTPClient     *http.Client
	Timeout        time.Duration
}

// NewClientset builds a `kubernetes.Interface` backed by `k8s.io/client-go`.
// Priority:
//  1. Explicit `APIServerURL` (or custom `HTTPClient`)
//  2. Explicit `KubeconfigPath` or `KUBECONFIG` env var
//  3. `rest.InClusterConfig()` when running inside a K8s Pod
func NewClientset(opts ClientOptions) (kubernetes.Interface, error) {
	restCfg, err := BuildRESTConfig(opts)
	if err != nil {
		return nil, err
	}
	if opts.HTTPClient != nil {
		return kubernetes.NewForConfigAndClient(restCfg, opts.HTTPClient)
	}
	return kubernetes.NewForConfig(restCfg)
}

// BuildRESTConfig resolves a `*rest.Config` for communicating with `kube-apiserver`.
func BuildRESTConfig(opts ClientOptions) (*rest.Config, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}

	if strings.TrimSpace(opts.APIServerURL) != "" {
		cfg := &rest.Config{
			Host:        strings.TrimSpace(opts.APIServerURL),
			BearerToken: strings.TrimSpace(opts.BearerToken),
			Timeout:     timeout,
		}
		if cfg.BearerToken == "" {
			if tokBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token"); err == nil {
				cfg.BearerToken = strings.TrimSpace(string(tokBytes))
			}
		}
		if opts.HTTPClient == nil {
			caPath := strings.TrimSpace(opts.CACertPath)
			if caPath == "" {
				if _, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"); err == nil {
					caPath = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
				}
			}
			if caPath != "" {
				cfg.TLSClientConfig = rest.TLSClientConfig{CAFile: caPath}
			}
		}
		return cfg, nil
	}

	kubeconfig := strings.TrimSpace(opts.KubeconfigPath)
	if kubeconfig == "" {
		kubeconfig = strings.TrimSpace(os.Getenv("KUBECONFIG"))
	}
	if kubeconfig != "" {
		cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, fmt.Errorf("load kubeconfig %s: %w", kubeconfig, err)
		}
		cfg.Timeout = timeout
		return cfg, nil
	}

	inCluster, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("resolve in-cluster k8s config: %w", err)
	}
	inCluster.Timeout = timeout
	return inCluster, nil
}
