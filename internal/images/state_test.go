package images

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// stateEngine answers with what the engine really sends, secrets included, and records what it was asked.
type stateEngine struct {
	list     string
	inspects map[string]string // by container id
	asked    []string
	status   int // of every answer; 0: 200
}

func (e *stateEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.asked = append(e.asked, r.Method+" "+r.URL.RequestURI())
	if e.status != 0 {
		w.WriteHeader(e.status)
		return
	}
	if r.URL.Path == "/containers/json" {
		fmt.Fprint(w, e.list)
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
	if d, ok := e.inspects[id]; ok {
		fmt.Fprint(w, d)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func listed(id, name, state, status, labels string) string {
	return fmt.Sprintf(`{"Id":%q,"Names":["/%s"],"Image":"app:1","State":%q,"Status":%q,"Labels":{%s},
		"Ports":[{"PublicPort":8443}],"Mounts":[{"Source":"/srv/secret"}],"Command":"run --token s3cret"}`, id, name, state, status, labels)
}

func inspected(name, state, health, restart string, exit int) string {
	h := ""
	if health != "" {
		h = fmt.Sprintf(`,"Health":{"Status":%q,"Log":[{"Output":"s3cret"}]}`, health)
	}
	return fmt.Sprintf(`{"Name":"/%s","Path":"run","Args":["--token","s3cret"],"Mounts":[{"Source":"/srv/secret"}],
		"Config":{"Image":"app:1","Env":["PASSWORD=s3cret"],"Labels":{"owner":"s3cret"}},
		"HostConfig":{"RestartPolicy":{"Name":%q},"Binds":["/srv/secret:/data"]},
		"State":{"Status":%q,"ExitCode":%d,"StartedAt":"2026-10-01T06:00:00.123456789Z","FinishedAt":"0001-01-01T00:00:00Z"%s}}`,
		name, restart, state, exit, h)
}

func stateReader(t *testing.T, e *stateEngine) *StateReader {
	t.Helper()
	ts := httptest.NewServer(e)
	t.Cleanup(ts.Close)
	return &StateReader{Engine: Engine{Base: ts.URL, Client: ts.Client()}}
}

func TestContainerStates(t *testing.T) {
	a, b, c, d := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	compose := `"com.docker.compose.project":"shop","com.docker.compose.service":"web"`
	e := &stateEngine{
		list: "[" + strings.Join([]string{listed(a, "shop-web-1", "running", "Up 3 hours (healthy)", compose),
			listed(b, "job", "exited", "Exited (1) 2 hours ago", ""),
			listed(c, "shop-web-run-1", "exited", "Exited (0) 2 hours ago", compose+`,"com.docker.compose.oneoff":"True"`),
			listed(d, "gone", "running", "Up 3 hours", "")}, ",") + "]",
		inspects: map[string]string{a: inspected("shop-web-1", "running", "healthy", "always", 0),
			b: inspected("job", "exited", "", "no", 1)}, // d was removed after the list
	}
	r := stateReader(t, e)
	got, code := r.Read(context.Background())
	if code != "" || len(got) != 2 {
		t.Fatalf("%q %+v", code, got)
	}
	web, job := got[0], got[1]
	if web.Name != "shop-web-1" || web.Service.Name() != "shop/web" || web.Health != "healthy" || web.Restart != "always" ||
		web.StartedAt.IsZero() || !web.FinishedAt.IsZero() || job.State != "exited" || job.ExitCode != 1 || job.Service.Project != "" {
		t.Fatalf("%+v", got)
	}
	if s := fmt.Sprintf("%+v", got); strings.Contains(s, "s3cret") || strings.Contains(s, "secret") || strings.Contains(s, "8443") {
		t.Fatalf("what is never reported was read: %s", s)
	}

	// The next look inspects again only what changed in the list, and what has a health check.
	e.asked = nil
	if _, code := r.Read(context.Background()); code != "" {
		t.Fatal(code)
	}
	want := []string{"GET /containers/json?all=1", "GET /containers/" + a + "/json", "GET /containers/" + d + "/json"}
	if strings.Join(e.asked, "\n") != strings.Join(want, "\n") {
		t.Fatalf("asked %v", e.asked)
	}
	e.asked, e.list = nil, strings.Replace(e.list, "Exited (1) 2 hours ago", "Up 2 seconds", 1)
	e.inspects[b] = inspected("job", "running", "", "no", 0)
	if got, _ := r.Read(context.Background()); got[1].State != "running" || len(e.asked) != 4 {
		t.Fatalf("a container that started again: %+v after %v", got[1], e.asked)
	}

	e.status = http.StatusInternalServerError
	if got, code := r.Read(context.Background()); got != nil || code != CodeEngineUnreachable {
		t.Fatalf("an engine that does not answer: %q %+v", code, got)
	}
}

func TestContainerStatesWithoutEngine(t *testing.T) {
	r := &StateReader{Engine: NewEngine(t.TempDir() + "/none.sock")}
	if got, code := r.Read(context.Background()); got != nil || code != CodeNoEngine {
		t.Fatalf("%q %+v", code, got)
	}
}

// Behind the allowlist proxy only the list of running containers is asked for: it refuses all=1 and the inspection.
func TestContainerStatesThroughTheProxy(t *testing.T) {
	a := strings.Repeat("a", 64)
	e := &stateEngine{list: "[" + listed(a, "web", "running", "Up 3 hours (unhealthy)", "") + "]"}
	r := stateReader(t, e)
	r.Engine.ListOnly = true
	got, code := r.Read(context.Background())
	if code != "" || len(got) != 1 || got[0].Inspected || got[0].Health != "" || got[0].State != "running" {
		t.Fatalf("%q %+v", code, got)
	}
	if strings.Join(e.asked, " ") != "GET /containers/json" {
		t.Fatalf("asked %v", e.asked)
	}
}
