package software

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
)

// Config is the section software of agent.yaml. Empty: nothing is read or sent.
type Config struct {
	Containers bool `yaml:"containers"`
	// Services: systemd service units (".service" may be left out), on Windows services by their name or display name.
	// * stands for any characters.
	Services []string `yaml:"services"`
	// Problem: an entry that is down is a problem of the host at the hub.
	Problem bool `yaml:"problem"`
}

func (c Config) On() bool { return c.Containers || len(c.Services) > 0 }

// Kinds are those the section asks for.
func (c Config) Kinds() []Kind {
	out := []Kind{}
	if c.Containers {
		out = append(out, KindContainer)
	}
	if len(c.Services) > 0 {
		out = append(out, KindService)
	}
	return out
}

// Issue is a key below software and what is wrong with it.
type Issue struct{ Field, Text string }

const (
	maxPatterns   = 64
	maxPatternLen = 256
)

// unitPattern: the characters of a unit name, and *. The other wildcards of systemctl would not mean the same on Windows.
var unitPattern = regexp.MustCompile(`^[A-Za-z0-9:_.\\@*-]+$`)

const unitSuffix = ".service"

var otherUnits = []string{".socket", ".timer", ".mount", ".automount", ".target", ".path", ".device", ".slice", ".scope", ".swap"}

func (c Config) Validate(goos string) []Issue {
	var out []Issue
	add := func(field, format string, a ...any) { out = append(out, Issue{field, fmt.Sprintf(format, a...)}) }
	if c.Containers && goos != "linux" {
		add("containers", "containers are read from the engine's unix socket on Linux only")
	}
	if len(c.Services) > 0 && goos != "linux" && goos != "windows" {
		add("services", "built for Linux (systemd) and Windows only")
	}
	if c.Problem && !c.On() {
		add("problem", "only with containers or services, which name what is looked at")
	}
	if len(c.Services) > maxPatterns {
		add("services", "more than %d entries", maxPatterns)
	}
	for i, p := range c.Services {
		field := fmt.Sprintf("services[%d]", i)
		switch {
		case strings.TrimSpace(p) == "" || len(p) > maxPatternLen || !protocol.PlainText(p):
			add(field, "empty, longer than %d bytes or with control characters", maxPatternLen)
		case strings.Trim(strings.TrimSuffix(p, unitSuffix), "* ") == "":
			add(field, "%q names every service of the system; name your own", p)
		case goos == "linux" && !unitPattern.MatchString(p):
			add(field, "%q is not the name of a systemd unit; only * stands for other characters", p)
		case goos == "linux" && hasOtherSuffix(p):
			add(field, "%q is no service: only units that end in %s are read", p, unitSuffix)
		}
	}
	return out
}

func hasOtherSuffix(p string) bool {
	for _, s := range otherUnits {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}
