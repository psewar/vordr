package nas

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/target"
)

type service struct {
	Image       string   `yaml:"image"`
	User        string   `yaml:"user"`
	ReadOnly    bool     `yaml:"read_only"`
	CapDrop     []string `yaml:"cap_drop"`
	SecurityOpt []string `yaml:"security_opt"`
	Privileged  bool     `yaml:"privileged"`
	Ports       []any    `yaml:"ports"`
	Networks    []string `yaml:"networks"`
	Volumes     []string `yaml:"volumes"`
	NetworkMode string   `yaml:"network_mode"`
	Pid         string   `yaml:"pid"`
}

type project struct {
	Services map[string]service `yaml:"services"`
	Networks map[string]struct {
		Internal bool `yaml:"internal"`
	} `yaml:"networks"`
}

func readProject(t *testing.T) project {
	t.Helper()
	raw, err := os.ReadFile("compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var p project
	if err := yaml.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// mounts: container path -> host path and whether read-only.
func mounts(s service) map[string]struct {
	host string
	ro   bool
} {
	out := map[string]struct {
		host string
		ro   bool
	}{}
	for _, v := range s.Volumes {
		parts := strings.Split(v, ":")
		out[parts[1]] = struct {
			host string
			ro   bool
		}{parts[0], len(parts) > 2 && parts[2] == "ro"}
	}
	return out
}

// Both containers are locked down, the proxy alone holds the socket, on the internal network alone (ADR-0272).
func TestTheContainersAreLockedDown(t *testing.T) {
	p := readProject(t)
	if len(p.Services) != 2 {
		t.Fatalf("services: %v", p.Services)
	}
	for name, s := range p.Services {
		if !s.ReadOnly || !slices.Equal(s.CapDrop, []string{"ALL"}) || !slices.Contains(s.SecurityOpt, "no-new-privileges:true") ||
			s.Privileged || len(s.Ports) > 0 || s.NetworkMode != "" || s.Pid != "" {
			t.Errorf("%s is not locked down: %+v", name, s)
		}
		for target, m := range mounts(s) {
			if m.host == "/var/run/docker.sock" && name != "engine-proxy" {
				t.Errorf("%s holds the engine's socket at %s", name, target)
			}
		}
	}
	proxy := p.Services["engine-proxy"]
	if !slices.Equal(proxy.Networks, []string{"engine"}) || !p.Networks["engine"].Internal {
		t.Errorf("the proxy is not on the internal network alone: %v, %+v", proxy.Networks, p.Networks)
	}
	if m := mounts(proxy)["/usr/local/etc/haproxy/haproxy.cfg"]; m.host != "./haproxy.cfg" || !m.ro {
		t.Errorf("the proxy's configuration: %+v", m)
	}
}

// Every file the driver reads is mounted read-only below root, and nothing of the agent's mounts is writable but
// its state volume (ADR-0271).
func TestTheAgentGetsWhatTheDriverReads(t *testing.T) {
	agent := readProject(t).Services["agent"]
	m := mounts(agent)
	for _, f := range target.DSMFiles() {
		covered := false
		for dir, mt := range m {
			if rel, err := filepath.Rel(dir, "/host/"+f); err == nil && !strings.HasPrefix(rel, "..") && mt.ro {
				covered = covered || strings.HasPrefix(dir, "/host/")
			}
		}
		if !covered {
			t.Errorf("/host/%s is not mounted read-only", f)
		}
	}
	for dir, mt := range m {
		if !mt.ro && dir != "/var/lib/vordr" {
			t.Errorf("%s is writable", dir)
		}
	}
	if m["/var/lib/vordr"].host != "state" || m["/etc/vordr/agent.yaml"].host != "./agent.yaml" {
		t.Errorf("state volume or agent.yaml: %+v", m)
	}
}

// The example agent.yaml passes check-config as it is, with root and the volume where the container has them.
func TestTheExampleConfigIsValid(t *testing.T) {
	raw, err := os.ReadFile("agent.yaml.example")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	_ = os.Mkdir(filepath.Join(root, "volume1"), 0o755)
	text := strings.ReplaceAll(string(raw), "/host", root)
	text = strings.Replace(text, `"<base64 public key of the hub, from: vordr-hub key>"`, `"`+testKey(t)+`"`, 1)
	text = strings.Replace(text, `"<base64 public key of the operator, from: vordr-release public-key>"`, `"`+testKey(t)+`"`, 1)
	cfg, issues := policy.Parse([]byte(text))
	if len(issues) > 0 {
		t.Fatalf("check-config: %v", issues)
	}
	if !cfg.Target.FromFiles() || !cfg.AgentUpdate.Enabled || cfg.Packages.ContainerEngine != "http://engine-proxy:2375" {
		t.Errorf("parsed: %+v", cfg)
	}
}

func testKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub)
}
