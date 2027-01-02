package facts

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/runner"
)

func TestLinuxHardware(t *testing.T) {
	const dmi = "/sys/class/dmi/id/"
	const cpuinfo = "processor\t: 0\nmodel\t\t: 85\nmodel name\t: Example(R)  CPU 6100 @ 2.10GHz\nprocessor\t: 1\n" +
		"model name\t: second\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  Hardware
	}{
		"a server": {map[string]string{dmi + "sys_vendor": "Example Corp\n", dmi + "product_name": "Server 100  Gen2\n",
			dmi + "board_vendor": "Other\n", dmi + "board_name": "Board 7\n", "/proc/cpuinfo": cpuinfo,
			"/proc/meminfo": "MemTotal:       65536000 kB\nMemFree:        1 kB\n"},
			Hardware{"Example Corp", "Server 100 Gen2", "Example(R) CPU 6100 @ 2.10GHz", 65536000 << 10}},
		"a self-built PC names its mainboard": {map[string]string{dmi + "sys_vendor": "System manufacturer\n",
			dmi + "product_name": "System Product Name\n", dmi + "board_vendor": "Example Boards\n", dmi + "board_name": "Z1\n"},
			Hardware{Vendor: "Example Boards", Model: "Z1"}},
		"only the model unnamed: no maker next to a foreign board": {map[string]string{dmi + "sys_vendor": "Example Corp\n",
			dmi + "product_name": "To Be Filled By O.E.M.\n", dmi + "board_name": "Z1\n"}, Hardware{Model: "Z1"}},
		"nothing named": {map[string]string{dmi + "sys_vendor": "Example Corp\n", dmi + "product_name": "Default string\n",
			dmi + "board_name": "\n"}, Hardware{}},
		"a board with a device tree": {map[string]string{"/proc/device-tree/model": "Example Pi 4 Rev 1.4\x00",
			"/proc/cpuinfo": "processor\t: 0\nBogoMIPS\t: 108.00\n", "/proc/meminfo": "MemTotal: 1000 kB\n"},
			Hardware{Model: "Example Pi 4 Rev 1.4", Memory: 1000 << 10}},
		"memory in another form": {map[string]string{"/proc/meminfo": "MemTotal: many kB\n"}, Hardware{}},
		"no files":               {nil, Hardware{}},
	} {
		if got := linuxHardware(func(p string) string { return c.files[p] }); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// Nothing that identifies one device is read (ADR-0289).
func TestLinuxHardwareReadsNoSerialNumber(t *testing.T) {
	linuxHardware(func(p string) string {
		for _, word := range []string{"serial", "uuid", "asset"} {
			if strings.Contains(p, word) {
				t.Errorf("reads %s", p)
			}
		}
		return ""
	})
}

func TestNamedIsOneCleanLine(t *testing.T) {
	for in, want := range map[string]string{" A\tB\nC ": "A B C", "A\x00\x1b[2J": "A[2J", "A\xff": "A", "N/A": "", "": ""} {
		if got := named(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// An agent that knows no hardware sends the hello of before.
func TestNoHardwareIsAbsent(t *testing.T) {
	raw, err := json.Marshal(Host{Hostname: "host-a"})
	if err != nil || strings.Contains(string(raw), "hardware") {
		t.Fatalf("%s %v", raw, err)
	}
}

// On the machine the test runs on: a container reports none, anything else at least its memory.
func TestCollectReadsThisMachine(t *testing.T) {
	h := Collect(context.Background(), runner.Exec{})
	if h.GOOS != "linux" && h.GOOS != "windows" {
		t.Skip("no hardware on " + h.GOOS)
	}
	if h.InContainer() {
		if h.Hardware != (Hardware{}) {
			t.Fatalf("in a container: %+v", h.Hardware)
		}
		return
	}
	if h.Hardware.Memory < 64<<20 {
		t.Fatalf("%+v", h.Hardware)
	}
}
