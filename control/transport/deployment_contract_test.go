package transport

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCloudManifestProvidesRoutingAndRequiredPeerAuthentication(t *testing.T) {
	_, filename, _, _ := runtime.Caller(0)
	manifestPath := filepath.Join(filepath.Dir(filename), "../../../vbot-deploy/k8s/vbot-stack.yaml")
	data, err := os.ReadFile(manifestPath)
	if os.IsNotExist(err) {
		t.Skip("vbot-deploy sibling repository not checked out; validated in vbot-deploy CI")
	}
	if err != nil {
		t.Fatal(err)
	}
	docs := strings.Split(string(data), "\n---\n")
	var deployment, service, policy string
	for _, doc := range docs {
		switch {
		case strings.Contains(doc, "\nkind: Deployment\n") && strings.Contains(doc, "name: vbot-controld\n"):
			deployment = doc
		case strings.Contains(doc, "\nkind: Service\n") && strings.Contains(doc, "name: vbot-controld\n"):
			service = doc
		case strings.Contains(doc, "\nkind: NetworkPolicy\n"):
			policy = doc
		}
	}
	for _, required := range []string{"name: VBOT_INTERNAL_SECRET", "key: internal_secret"} {
		if !strings.Contains(deployment, required) {
			t.Errorf("missing required peer authentication setting %q", required)
		}
	}
	if strings.Contains(deployment, "key: internal_secret\n                  optional: true") {
		t.Fatal("peer secret must not be optional")
	}
	for _, required := range []string{"name: vbot-controld", "namespace: vbot-system", "app.kubernetes.io/name: vbot-controld", "port: 8787", "targetPort: 8787"} {
		if !strings.Contains(service, required) {
			t.Errorf("runner control-plane DNS target missing service contract %q", required)
		}
	}
	if !strings.Contains(policy, "app.kubernetes.io/name: vbot-sandbox-vm") {
		t.Fatal("sandbox NetworkPolicy must match vbot-sandbox-vm pod label")
	}
	dns := strings.Index(policy, "kubernetes.io/metadata.name: kube-system")
	if dns < 0 {
		t.Fatal("sandbox egress blocks ClusterFirst DNS")
	}
	section := policy[dns:]
	end := strings.Index(section, "\n    - to:")
	if end >= 0 {
		section = section[:end]
	}
	for _, required := range []string{"k8s-app: kube-dns", "protocol: TCP\n          port: 53", "protocol: UDP\n          port: 53"} {
		if !strings.Contains(section, required) {
			t.Errorf("missing narrowly scoped DNS egress %q", required)
		}
	}
}
