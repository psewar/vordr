// Package readings measures what a host reports besides its updates (ADR-0237): the free space of its volumes and the
// size of the folders agent.yaml names. It only reads, judges against the limits of agent.yaml and tells the result as
// fixed codes with numbers. Names of files and subfolders never leave this package except to the command on the host
// (Local).
package readings

import (
	"context"
	"slices"
	"strings"
	"time"
)

// State is what a reading says, a fixed code.
type State string

const (
	StateOK      State = "ok"
	StateUnknown State = "unknown" // not measured; Reason says why
	// StateLow: a volume has less free space than its threshold.
	StateLow State = "low"
	// StateOverLimit: a folder is larger than its limit; without its old files it would not be, or agent.yaml names no age.
	StateOverLimit State = "over_limit"
	// StateOverLimitRecent: larger than its limit even without its old files - deleting them does not help.
	StateOverLimitRecent State = "over_limit_recent"
)

// Reason says why something was not measured, or not completely: with StateUnknown it was not, with a folder over its
// limit the sizes are at least these.
type Reason string

const (
	ReasonMissing    Reason = "missing"     // no folder at the path
	ReasonLink       Reason = "link"        // the path goes through a link or junction; agent.yaml names its target instead
	ReasonNotLocal   Reason = "not_local"   // not on a local disk; nothing was read there
	ReasonNotMounted Reason = "not_mounted" // no volume is mounted at the path, or the drive is not there
	ReasonUnreadable Reason = "unreadable"  // the host refused to read it, or a part of it
	ReasonTimeout    Reason = "timeout"     // the time for one reading ran out first
)

// Ids of the volumes a host reports without an entry in agent.yaml. Windows adds one per further drive (DriveID).
const (
	VolumeSystem = "system" // the system drive, or /
	VolumeBoot   = "boot"   // /boot, where it is a volume of its own
)

// Volume is the free space of one volume.
type Volume struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	State  State  `json:"state"`
	Reason Reason `json:"reason,omitempty"`
	Size   int64  `json:"size"` // bytes; 0 with StateUnknown
	Free   int64  `json:"free"` // bytes
	Low    int64  `json:"low"`  // below it the volume is low, in bytes; 0 with StateUnknown
}

// Folder is the size of one folder of agent.yaml, with its subfolders.
type Folder struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Path          string `json:"path"`
	Files         string `json:"files,omitempty"` // the pattern of the file names that count; empty: every file
	Max           int64  `json:"max"`             // the limit, in bytes
	OlderThanDays int    `json:"older_than_days,omitempty"`
	State         State  `json:"state"`
	Reason        Reason `json:"reason,omitempty"`
	Size          int64  `json:"size"` // bytes
	Count         int64  `json:"count"`
	// OldSize and OldCount: of these, the files older than OlderThanDays.
	OldSize  int64 `json:"old_size"`
	OldCount int64 `json:"old_count"`
	// Oldest: the last modification of the oldest file; nil without a file.
	Oldest *time.Time `json:"oldest,omitempty"`
	// Removable: agent.yaml lets a job delete the old files (remove_old, ADR-0248), and this agent may. The agent clears
	// it where it runs without an administrator's rights.
	Removable bool `json:"removable,omitempty"`
	// Auto: agent.yaml also lets the hub start that deletion itself, once a day in the install window (auto_remove,
	// ADR-0250). Only with Removable; the agent clears both together.
	Auto bool `json:"auto,omitempty"`
}

// Readings is one reading of a host. A further kind of value becomes a further field; a hub that does not know it
// ignores it.
type Readings struct {
	CheckedAt time.Time `json:"checked_at"`
	Volumes   []Volume  `json:"volumes"`
	Folders   []Folder  `json:"folders"`
}

// VolumeSpec is an entry of storage.volumes, or a volume the host reports anyway. LowMB 0: the default threshold.
type VolumeSpec struct {
	ID    string
	Path  string // empty for a volume that is reported anyway (OwnVolume)
	LowMB int
}

// FolderSpec is an entry of storage.folders. RemoveOld: a job may delete its old files (ADR-0248); AutoRemove: the hub
// starts that job itself (ADR-0250).
type FolderSpec struct {
	ID            string
	Name          string
	Path          string
	Files         string
	MaxMB         int
	OlderThanDays int
	RemoveOld     bool
	AutoRemove    bool
}

// Options is what to read. MinLow: per volume id the free space an install asks for on it; its default threshold is
// never below.
type Options struct {
	Volumes []VolumeSpec
	Folders []FolderSpec
	MinLow  map[string]int64
	// OnlyEntries: read the volumes of Volumes alone, not the host's own. An agent in a container on an appliance
	// reports the appliance's volumes mounted into it; its own root would be the container's (ADR-0271).
	OnlyEntries bool
	// DeviceRoot: where the device's folders are mounted in that container. A volume below it is reported by the
	// device's own path (/host/volume1 as /volume1): the path in the container says nothing to whoever reads it.
	DeviceRoot string
}

// The default threshold of a volume: a tenth of it, but no more than maxDefaultLow - on a large disk a tenth would be
// hundreds of gigabytes.
const (
	defaultLowShare = 10
	maxDefaultLow   = 5 << 30
	mib             = 1 << 20
)

// host is what a reading asks of the system, each answer for the moment of the reading (newHost).
type host interface {
	// own: the volumes reported without an entry, each with its path.
	own() []VolumeSpec
	// ownPath: the path of a volume that is reported anyway where it exists (OwnVolume).
	ownPath(id string) string
	// mounted reports whether a volume is mounted exactly at path.
	mounted(path string) bool
	// local reports whether the file system that holds path is local. It does not touch path: a network file system
	// whose server is gone would hang whoever does.
	local(path string) bool
	// mountsBelow: the mount points inside path.
	mountsBelow(path string) map[string]bool
	// space: the size of the volume mounted at path and the space a process of the agent can use there.
	space(path string) (size, free int64, ok bool)
}

// Subfolder is how much of a folder lies in one of its direct subfolders ("." for the files in the folder itself). Only
// the command on the host prints it.
type Subfolder struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// LocalFolder is a Folder with its largest subfolders, for the command on the host.
type LocalFolder struct {
	Folder
	LargestSubfolders []Subfolder `json:"largest_subfolders"`
}

// LocalReadings is what the command on the host prints: the reading the agent would send, with subfolders.
type LocalReadings struct {
	CheckedAt time.Time     `json:"checked_at"`
	Volumes   []Volume      `json:"volumes"`
	Folders   []LocalFolder `json:"folders"`
}

// Supported reports whether this system can be read.
func Supported() bool { return supported }

// Read measures everything opt names, until ctx ends: what was not reached by then is unknown (ReasonTimeout).
func Read(ctx context.Context, opt Options, now time.Time) Readings {
	l := Local(ctx, opt, now)
	out := Readings{CheckedAt: l.CheckedAt, Volumes: l.Volumes, Folders: make([]Folder, 0, len(l.Folders))}
	for _, f := range l.Folders {
		out.Folders = append(out.Folders, f.Folder)
	}
	return out
}

// Local is Read with the largest subfolders of each folder, for the person at the host.
func Local(ctx context.Context, opt Options, now time.Time) LocalReadings {
	return read(ctx, newHost(), opt, now)
}

func read(ctx context.Context, h host, opt Options, now time.Time) LocalReadings {
	out := LocalReadings{CheckedAt: now.UTC(), Volumes: []Volume{}, Folders: make([]LocalFolder, 0, len(opt.Folders))}
	volumes := volumesToRead(h, opt.Volumes)
	if opt.OnlyEntries {
		volumes = opt.Volumes
	}
	for _, v := range volumes {
		read := readVolume(h, v, opt.MinLow[v.ID])
		read.Path = devicePath(opt.DeviceRoot, read.Path)
		out.Volumes = append(out.Volumes, read)
	}
	for _, f := range opt.Folders {
		out.Folders = append(out.Folders, readFolder(ctx, h, f, now))
	}
	return out
}

// devicePath: path as the device names it, for a path below root; any other path as it is.
func devicePath(root, path string) string {
	if root == "" {
		return path
	}
	root = strings.TrimSuffix(root, "/") // the device's paths are slash paths, also when read on another system
	if rest, ok := strings.CutPrefix(path, root+"/"); ok && rest != "" {
		return "/" + rest
	}
	return path
}

// volumesToRead: the host's own volumes, with the threshold of an entry that names one, then the further entries. An
// entry for an own volume that is not there stays in the list, so that it shows as not mounted.
func volumesToRead(h host, entries []VolumeSpec) []VolumeSpec {
	out := slices.Clone(h.own())
	for _, e := range entries {
		if i := slices.IndexFunc(out, func(v VolumeSpec) bool { return v.ID == e.ID }); i >= 0 {
			out[i].LowMB = e.LowMB
			continue
		}
		if e.Path == "" {
			e.Path = h.ownPath(e.ID)
		}
		out = append(out, e)
	}
	return out
}

func readVolume(h host, spec VolumeSpec, minLow int64) Volume {
	v := Volume{ID: spec.ID, Path: spec.Path, State: StateUnknown}
	switch {
	case !h.local(spec.Path):
		v.Reason = ReasonNotLocal
		return v
	case !h.mounted(spec.Path):
		// Without this a disk that is not there would show the free space of the volume below its mount point.
		v.Reason = ReasonNotMounted
		return v
	}
	size, free, ok := h.space(spec.Path)
	if !ok || size <= 0 || free < 0 {
		v.Reason = ReasonUnreadable
		return v
	}
	v.Size, v.Free, v.Low = size, free, int64(spec.LowMB)*mib
	if spec.LowMB == 0 {
		v.Low = max(min(size/defaultLowShare, maxDefaultLow), minLow)
	}
	v.State = StateOK
	if free < v.Low {
		v.State = StateLow
	}
	return v
}

// judge sets the state of a folder from its sizes. incomplete: why the reading missed a part of the folder, "" when it
// did not. An incomplete reading is a lower bound: above the limit it decides, below it says nothing.
func (f *Folder) judge(incomplete Reason) {
	f.Reason = incomplete
	switch {
	case f.Size > f.Max && f.OlderThanDays > 0 && f.Size-f.OldSize > f.Max:
		f.State = StateOverLimitRecent
	case f.Size > f.Max:
		f.State = StateOverLimit
	case incomplete != "":
		f.State = StateUnknown
	default:
		f.State = StateOK
	}
}
