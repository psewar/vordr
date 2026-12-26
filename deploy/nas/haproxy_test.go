package nas

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	image     = "sha256:" + strings.Repeat("1", 64)
	container = strings.Repeat("a", 64)
)

// requests the agent sends, and those the proxy must refuse (ADR-0272).
var (
	passed = []string{
		"GET /containers/json",
		"GET /v1.43/containers/json",
		"GET /images/" + image + "/json",
		"GET /v1.47/images/" + image + "/json",
	}
	refused = []string{
		"GET /containers/" + container + "/json", // the inspect carries the environment
		"GET /containers/" + container + "/archive?path=/etc",
		"GET /images/postgres:16/json", // a reference, not an id
		"GET /images/" + image + "/json/../../containers/" + container + "/json",
		"GET /images/" + strings.TrimSuffix(image, "1") + "/json",
		"GET /containers/json?all=1",
		"GET /_ping",
		"GET /info",
		"GET /events",
		"POST /containers/json",
		"POST /containers/create",
		"DELETE /images/" + image,
		"HEAD /containers/json",
	}
)

// allowedPaths: the path patterns of haproxy.cfg's allowlist.
func allowedPaths(t *testing.T) []*regexp.Regexp {
	t.Helper()
	f, err := os.Open("haproxy.cfg")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []*regexp.Regexp
	s := bufio.NewScanner(f)
	for s.Scan() {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(s.Text()), "acl allowed path_reg "); ok {
			out = append(out, regexp.MustCompile(rest))
		}
	}
	if len(out) != 2 {
		t.Fatalf("%d allowed paths in haproxy.cfg", len(out))
	}
	return out
}

// The allowlist of haproxy.cfg, read as the proxy reads it: GET only, no query, one of its path patterns.
func TestTheAllowlistLetsTheListAndImagesThrough(t *testing.T) {
	paths := allowedPaths(t)
	allowed := func(req string) bool {
		method, target, _ := strings.Cut(req, " ")
		path, query, _ := strings.Cut(target, "?")
		return method == http.MethodGet && query == "" &&
			slices.ContainsFunc(paths, func(r *regexp.Regexp) bool { return r.MatchString(path) })
	}
	for _, r := range passed {
		if !allowed(r) {
			t.Errorf("refused: %s", r)
		}
	}
	for _, r := range refused {
		if allowed(r) {
			t.Errorf("let through: %s", r)
		}
	}
}

// The real proxy, in the HAProxy image, in front of a recorded engine: what passes reaches the engine, the rest gets
// 403 and never reaches it. It needs Docker and runs only when VORDR_TEST_DOCKER=1 asks for it.
func TestTheProxyInFrontOfAnEngine(t *testing.T) {
	if os.Getenv("VORDR_TEST_DOCKER") != "1" {
		t.Skip("set VORDR_TEST_DOCKER=1 to run HAProxy in Docker")
	}
	dir, err := os.MkdirTemp("", "proxy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sock, 0o666)
	var mu sync.Mutex
	var reached []string
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request) {
		mu.Lock()
		reached = append(reached, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		_, _ = w.Write([]byte("[]"))
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { srv.Close() })

	cfg, _ := filepath.Abs("haproxy.cfg")
	name := fmt.Sprintf("vordr-proxy-test-%d", os.Getpid())
	run := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--user", "0", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--read-only", "-p", "127.0.0.1::2375",
		"-v", sock+":/var/run/docker.sock", "-v", cfg+":/usr/local/etc/haproxy/haproxy.cfg:ro", "haproxy:3.2-alpine")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	out, err := exec.Command("docker", "port", name, "2375/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	client := &http.Client{Timeout: 5 * time.Second}
	send := func(req string) int {
		method, target, _ := strings.Cut(req, " ")
		r, _ := http.NewRequestWithContext(context.Background(), method, "http://"+addr+target, nil)
		r.URL.Opaque = "//" + addr + target // as sent: no cleaning of the path
		resp, err := client.Do(r)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	deadline := time.Now().Add(20 * time.Second)
	for send(passed[0]) != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("the proxy did not come up")
		}
		time.Sleep(200 * time.Millisecond)
	}
	mu.Lock()
	reached = nil
	mu.Unlock()
	for _, r := range passed {
		if code := send(r); code != http.StatusOK {
			t.Errorf("%s: %d", r, code)
		}
	}
	for _, r := range refused {
		if code := send(r); code != http.StatusForbidden {
			t.Errorf("%s: %d", r, code)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(reached, passed) {
		t.Errorf("reached the engine: %q", reached)
	}
}
