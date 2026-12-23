//go:build !windows

package images

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// allowlist is what the proxy of ADR-0272 lets through; the fake answers 403 to anything else, as HAProxy does.
var allowlist = regexp.MustCompile(`^/(containers/json|images/sha256:[0-9a-f]{64}/json)$`)

// proxiedEngine answers like the engine behind the allowlist proxy and records what was refused.
type proxiedEngine struct {
	mu      sync.Mutex
	refused []string
}

func (p *proxiedEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !allowlist.MatchString(r.URL.Path) || r.URL.RawQuery != "" {
		p.mu.Lock()
		p.refused = append(p.refused, r.Method+" "+r.URL.RequestURI())
		p.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var v any
	switch r.URL.Path {
	case "/containers/json":
		v = []map[string]any{
			{"Id": ctrA, "Names": []string{"/db"}, "Image": "postgres:16", "ImageID": imgPG},
			{"Id": ctrB, "Names": []string{"/db-replica"}, "Image": "postgres:16", "ImageID": imgPG},
			{"Id": ctrF, "Names": []string{"/web-api-1"}, "Image": "web:local", "ImageID": imgWeb,
				"Labels": map[string]string{"com.docker.compose.project": "web", "com.docker.compose.service": "api"}},
			// its tag moved to a newer image since: the list names the image id, no reference is left
			{"Id": ctrC, "Names": []string{"/old"}, "Image": imgApp, "ImageID": imgApp},
			{"Id": "not-an-id", "Names": []string{"/odd"}, "Image": "odd:1", "ImageID": imgApp},
		}
	case "/images/" + imgPG + "/json":
		v = map[string]any{"RepoDigests": []string{"postgres@" + digestPG}, "RepoTags": []string{"postgres:16"},
			"Created": "2026-10-01T00:00:00Z", "Os": "linux", "Architecture": "amd64"}
	case "/images/" + imgWeb + "/json":
		v = map[string]any{"RepoDigests": []string{"web@" + digestWeb}, "Created": "2026-10-03T00:00:00Z",
			"Os": "linux", "Architecture": "amd64", "Config": map[string]any{"Labels": map[string]string{
				"com.docker.compose.project": "web"}}}
	case "/images/" + imgApp + "/json":
		v = map[string]any{"Created": "2026-10-02T00:00:00Z", "Os": "linux", "Architecture": "amd64"}
	default:
		http.NotFound(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

// Through the proxy the images come from the list and the image inspect alone (ADR-0272): no container inspect,
// nothing read inside a container, and the location names the proxy.
func TestProxiedEngineReadsTheListOnly(t *testing.T) {
	p := &proxiedEngine{}
	srv := httptest.NewServer(p)
	defer srv.Close()
	e := NewProxiedEngine(srv.URL + "/")
	run, code := e.Running(context.Background())
	if code != "" || len(run) != 3 {
		t.Fatalf("code %q, %+v", code, run)
	}
	pg := run[0]
	if pg.Reference != "postgres:16" || strings.Join(pg.Containers, ",") != "db,db-replica" || pg.ContainerID != "" ||
		pg.BuiltLocally || pg.Platform.Architecture != "amd64" {
		t.Errorf("postgres: %+v", pg)
	}
	if web := run[1]; strings.Join(web.Services, ",") != "web/api" || !web.BuiltLocally {
		t.Errorf("Compose service from the list's labels: %+v", web)
	}
	if old := run[2]; old.Reference != "" || old.Containers[0] != "old" {
		t.Errorf("moved tag: %+v", old)
	}
	loc := Location(run, code, e.Where())
	if loc.Path != srv.URL || loc.Skipped != 1 || len(loc.Packages) != 2 {
		t.Fatalf("location: %+v", loc)
	}
	if contents := e.Contents(context.Background(), ctrA); contents.Code == "" {
		t.Errorf("a read inside a container through the proxy: %+v", contents)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.refused {
		if !strings.Contains(r, "/containers/"+ctrA+"/archive") { // the Contents call above, refused by the proxy
			t.Errorf("the agent asked the proxy for %s", r)
		}
	}
}

// A proxy that is down or refuses the list is engine_unreachable, never no_engine: there is no socket to look for.
func TestProxiedEngineStates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	if run, code := NewProxiedEngine(srv.URL).Running(context.Background()); code != CodeEngineUnreachable || run != nil {
		t.Errorf("refused: %q %+v", code, run)
	}
	srv.Close()
	if _, code := NewProxiedEngine(srv.URL).Running(context.Background()); code != CodeEngineUnreachable {
		t.Errorf("down: %q", code)
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://198.51.100.7/containers/json", http.StatusFound)
	}))
	defer redirect.Close()
	if _, code := NewProxiedEngine(redirect.URL).Running(context.Background()); code != CodeEngineUnreachable {
		t.Errorf("redirect followed: %q", code)
	}
}
