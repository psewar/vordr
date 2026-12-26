//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/agent"
	"github.com/psewar/vordr/internal/policy"
)

// An instance on its own device gets its volumes, its images and, under the supervisor only, its self-update
// (ADR-0271..0263); the wiring once left the self-update out.
func TestOnItsDevice(t *testing.T) {
	dir := t.TempDir()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	path := writeFile(t, filepath.Join(dir, "agent.yaml"), "node: nas\nstate_dir: "+dir+
		"\ntarget: {driver: synology-dsm-files, root: "+dir+"}\nstorage: {volumes: [{id: volume1, path: "+dir+"}]}\n"+
		"packages: {containers: true, container_engine: \"http://engine-proxy:2375\"}\n"+
		"agent_update: {enabled: true, public_key: \""+base64.StdEncoding.EncodeToString(pub)+"\"}\n")
	cfg, issues, _, err := policy.Load(path)
	if err != nil || len(issues) > 0 {
		t.Fatalf("%v %v", err, issues)
	}
	var logged bytes.Buffer
	t.Setenv(agent.SupervisorEnv, "")
	client := &agent.Client{}
	onItsDevice(client, cfg, path, log.New(&logged, "", 0))
	if client.Readings == nil || client.Inventory == nil || client.Updater != nil ||
		!strings.Contains(logged.String(), "self-update off") {
		t.Fatalf("outside the supervisor: readings %v inventory %v updater %v, log %q", client.Readings != nil,
			client.Inventory != nil, client.Updater, logged.String())
	}
	t.Setenv(agent.SupervisorEnv, strconv.Itoa(os.Getppid()))
	client = &agent.Client{}
	onItsDevice(client, cfg, path, log.New(&logged, "", 0))
	if client.Updater == nil {
		t.Fatalf("under the supervisor: no self-update, log %q", logged.String())
	}
}

// storage measures the volumes of an instance on its device, as check-config says; one for an appliance elsewhere
// has none.
func TestStorageOnItsDevice(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, filepath.Join(dir, "agent.yaml"), "node: nas\nstate_dir: "+dir+
		"\ntarget: {driver: synology-dsm-files, root: "+dir+"}\nstorage: {volumes: [{id: volume1, path: "+dir+"}]}\n")
	var out bytes.Buffer
	if code := storage(path, &out); code != 0 || !strings.Contains(out.String(), "volume1") {
		t.Fatalf("%d %s", code, out.String())
	}
}

func TestConfigOfTheSupervisedAgent(t *testing.T) {
	for want, args := range map[string][]string{
		"/a":                     {"run", "--config", "/a"},
		"/b":                     {"run", "--config=/b"},
		policy.DefaultConfigPath: {"run"},
	} {
		if got := configOf(args); got != want {
			t.Errorf("%v: %s, want %s", args, got, want)
		}
	}
}
