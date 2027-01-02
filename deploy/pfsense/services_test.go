package pfsense

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var answeredAt = regexp.MustCompile(`^answered_at=[0-9]+\n`)

// services is the answer of the forced command without the time of the answer.
func (b *box) services() string {
	b.t.Helper()
	out, code := b.call("services")
	if code != 0 || !answeredAt.MatchString(out) {
		b.t.Fatalf("services: exit %d %q", code, out)
	}
	return answeredAt.ReplaceAllString(out, "")
}

// phpRuns: how often the root job asked pfSense for its services.
func (b *box) phpRuns() int {
	raw, _ := os.ReadFile(filepath.Join(b.dir, "php.log"))
	return strings.Count(string(raw), "run\n")
}

// The list goes from pfSense's own functions to the forced command, without what PHP prints besides it; it is read again
// only after a few minutes (ADR-0290).
func TestServices(t *testing.T) {
	b := newBox(t)
	if got := b.services(); got != "services_checked_at=never\n" {
		t.Errorf("before the root job: %q", got)
	}
	b.runRoot()
	first := b.services()
	_, list, _ := strings.Cut(first, "\n")
	if !strings.HasPrefix(first, "services_checked_at=1") ||
		list != "services_count=2\nservice=dns running auto DNS Resolver\nservice=proxy stopped unknown Load Balancer\n" {
		t.Errorf("after the root job: %q", first)
	}
	write(t, filepath.Join(b.dir, "services-answer"), "services_count=0\n", 0o644)
	b.runRoot()
	if got := b.services(); got != first || b.phpRuns() != 1 {
		t.Errorf("a minute later: %d runs of php, %q", b.phpRuns(), got)
	}
	old := time.Now().Add(-6 * time.Minute)
	must(t, os.Chtimes(filepath.Join(b.state, "services"), old, old))
	b.runRoot()
	if got := b.services(); !strings.HasSuffix(got, "\nservices_count=0\n") || b.phpRuns() != 2 {
		t.Errorf("minutes later: %d runs of php, %q", b.phpRuns(), got)
	}
}

// A reading that failed says so and leaves no list behind, not even the part PHP had printed; the rest of the job runs.
func TestServicesNotRead(t *testing.T) {
	b := newBox(t)
	write(t, filepath.Join(b.dir, "php-rc"), "255\n", 0o644)
	b.runRoot()
	if _, got, _ := strings.Cut(b.services(), "\n"); got != "services_error=255\n" {
		t.Errorf("%q", got)
	}
	if _, err := os.Stat(filepath.Join(b.state, "updates")); err != nil {
		t.Errorf("no update facts after it: %v", err)
	}
}
