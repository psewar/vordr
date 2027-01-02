//go:build windows

package facts

import (
	"golang.org/x/sys/windows/registry"

	"github.com/psewar/vordr/internal/live"
)

// windowsHardware reads what Windows takes from the firmware at every start and shows every user in the registry.
func windowsHardware() Hardware {
	const system = `HARDWARE\DESCRIPTION\System\`
	bios := registryTexts(system+"BIOS", "SystemManufacturer", "SystemProductName", "BaseBoardManufacturer",
		"BaseBoardProduct")
	var h Hardware
	h.Vendor, h.Model = machine(bios[0], bios[1], bios[2], bios[3])
	h.CPU = named(registryTexts(system+`CentralProcessor\0`, "ProcessorNameString")[0])
	if m, ok := live.NewHost().Memory(); ok {
		h.Memory = m.Total
	}
	return h
}

// registryTexts: the values of one key under HKEY_LOCAL_MACHINE, "" for each that is not there.
func registryTexts(path string, names ...string) []string {
	out := make([]string, len(names))
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return out
	}
	defer k.Close()
	for i, name := range names {
		out[i], _, _ = k.GetStringValue(name)
	}
	return out
}
