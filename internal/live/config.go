package live

import (
	"fmt"
	"slices"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
)

// Config is the section live of agent.yaml. Without Enabled nothing is read or sent. In the patterns * stands for any
// characters, and case does not matter.
type Config struct {
	Enabled  bool     `yaml:"enabled"`
	Services []string `yaml:"services"` // the name or the display name
	AppPools []string `yaml:"app_pools"`
	Sites    []string `yaml:"sites"`
	// Control: what the lists name may be started, stopped and restarted (ADR-0257), but for Protect.
	Control bool     `yaml:"control"`
	Protect []string `yaml:"protect"`
}

// Issue is a key below live and what is wrong with it.
type Issue struct{ Field, Text string }

const (
	maxPatterns   = 64
	maxPatternLen = 256
)

func (c Config) Validate(goos string) []Issue {
	var out []Issue
	add := func(field, format string, a ...any) { out = append(out, Issue{field, fmt.Sprintf(format, a...)}) }
	if c.Enabled && goos != "windows" {
		add("enabled", "only on Windows so far")
	}
	lists := []struct {
		field    string
		patterns []string
	}{{"services", c.Services}, {"app_pools", c.AppPools}, {"sites", c.Sites}, {"protect", c.Protect}}
	for _, l := range lists {
		if len(l.patterns) > 0 && !c.Enabled {
			add(l.field, "only with live.enabled")
		}
		if len(l.patterns) > maxPatterns {
			add(l.field, "more than %d entries", maxPatterns)
		}
		for i, p := range l.patterns {
			if strings.TrimSpace(p) == "" || len(p) > maxPatternLen || !protocol.PlainText(p) {
				add(fmt.Sprintf("%s[%d]", l.field, i), "empty, longer than %d bytes or with control characters", maxPatternLen)
			}
		}
	}
	for i, p := range c.Services {
		if p != "" && strings.Trim(p, "* ") == "" {
			add(fmt.Sprintf("services[%d]", i), "%q names every service of the system; name your own", p)
		}
	}
	if c.Control && len(c.Services)+len(c.AppPools)+len(c.Sites) == 0 {
		add("control", "only with services, app_pools or sites, which name what may be started and stopped")
	}
	return out
}

func (c Config) patterns(k Kind) []string {
	switch k {
	case KindService:
		return c.Services
	case KindAppPool:
		return c.AppPools
	case KindSite:
		return c.Sites
	}
	return nil
}

func (c Config) names(k Kind, name, display string) bool {
	return slices.ContainsFunc(c.patterns(k), func(p string) bool {
		return Match(p, name) || display != "" && Match(p, display)
	})
}

func (c Config) protects(name, display string) bool {
	return slices.ContainsFunc(c.Protect, func(p string) bool {
		return Match(p, name) || display != "" && Match(p, display)
	})
}

// Match reports whether s is what the pattern names: * stands for any characters, and case does not matter.
func Match(pattern, s string) bool {
	parts := strings.Split(strings.ToLower(pattern), "*")
	s = strings.ToLower(s)
	if len(parts) == 1 {
		return s == parts[0]
	}
	first, last := parts[0], parts[len(parts)-1]
	if !strings.HasPrefix(s, first) {
		return false
	}
	s = s[len(first):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, last)
}
