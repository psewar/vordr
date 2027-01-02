package facts

import (
	"os"
	"strconv"
	"strings"
	"unicode"
)

// Hardware is the machine the host runs on (ADR-0289). An empty field is one the agent could not find out. Serial
// numbers, asset tags and UUIDs are never read: they identify one device, and nothing here needs that.
type Hardware struct {
	Vendor string `json:"vendor,omitempty"`
	Model  string `json:"model,omitempty"`  // the machine's; of one its maker left unnamed, the mainboard's
	CPU    string `json:"cpu,omitempty"`    // the processor as it names itself
	Memory int64  `json:"memory,omitempty"` // bytes the system can use: a little less than is installed
}

// readFile is the content of a file, "" when it cannot be read: not every machine has every one of them.
func readFile(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

// linuxHardware reads what the kernel shows every user. PCs and virtual machines name themselves in the DMI table,
// boards without one in the device tree. read returns "" for a file that is not there.
func linuxHardware(read func(path string) string) Hardware {
	const dmi = "/sys/class/dmi/id/"
	var h Hardware
	h.Vendor, h.Model = machine(read(dmi+"sys_vendor"), read(dmi+"product_name"), read(dmi+"board_vendor"),
		read(dmi+"board_name"))
	if h.Model == "" {
		h.Model = named(read("/proc/device-tree/model"))
	}
	h.CPU = named(field(read("/proc/cpuinfo"), "model name"))
	if kb, ok := strings.CutSuffix(field(read("/proc/meminfo"), "MemTotal"), " kB"); ok {
		if n, err := strconv.ParseInt(kb, 10, 64); err == nil {
			h.Memory = n << 10
		}
	}
	return h
}

// field is the value of the first line "key : value", "" when there is none.
func field(text, key string) string {
	for line := range strings.Lines(text) {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// machine: the maker and the model of the whole machine; where its maker left the model unnamed, as on a self-built
// PC, those of the mainboard. Both come from the same pair, so that no maker stands next to a foreign model.
func machine(vendor, product, boardVendor, board string) (string, string) {
	if model := named(product); model != "" {
		return named(vendor), model
	}
	if model := named(board); model != "" {
		return named(boardVendor), model
	}
	return "", ""
}

// fillers are the texts firmware carries where nobody entered a name, in lower case.
var fillers = map[string]bool{"to be filled by o.e.m.": true, "o.e.m.": true, "oem": true, "default string": true,
	"system manufacturer": true, "system product name": true, "product name": true, "not applicable": true,
	"not specified": true, "not available": true, "n/a": true, "none": true, "unknown": true, "undefined": true}

// named is s on one line and without control characters, "" for a filler.
func named(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if fillers[strings.ToLower(s)] {
		return ""
	}
	return s
}
