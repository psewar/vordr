package inventory

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// account is the account a command for a location runs as: the agent's own, for the service LocalSystem (asOwner).
type account struct {
	sid *windows.SID
}

func (a account) String() string { return sidName(a.sid) }

func runsAs(string) (account, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return account{}, err
	}
	sid, err := user.User.Sid.Copy()
	return account{sid: sid}, err
}

// trustedInstaller: the service that owns what Windows itself installs; it has no well-known type of its own.
var trustedInstaller = sync.OnceValue(func() *windows.SID {
	sid, _ := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
	return sid
})

// trusts: sid is the account itself or one that administers the host - SYSTEM, the Administrators group,
// TrustedInstaller. Whoever is one of these needs no location to run code with the agent's rights.
func (a account) trusts(sid *windows.SID) bool {
	ti := trustedInstaller()
	return sid.Equals(a.sid) || sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || (ti != nil && sid.Equals(ti))
}

// template: sid stands for whoever creates or owns an entry (CREATOR OWNER, CREATOR GROUP, OWNER RIGHTS). The entry
// such a rule turns into names that account, and is judged where it stands.
func template(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinCreatorOwnerSid) || sid.IsWellKnown(windows.WinCreatorGroupSid) ||
		sid.IsWellKnown(windows.WinCreatorOwnerRightsSid)
}

// appPackages: the authority of the names Windows gives app packages and their capabilities (S-1-15-...).
var appPackages = windows.SidIdentifierAuthority{Value: [6]byte{0, 0, 0, 0, 0, 15}}

// packaged: sid names an app package or one of its capabilities, not an account. Windows gives a process in an app
// container only what its account and its package are both given, so such a rule gives no account a right it does
// not have through a rule of its own, which is judged there.
func packaged(sid *windows.SID) bool {
	return sid.IdentifierAuthority() == appPackages
}

func sidName(sid *windows.SID) string {
	// The name is for the reader of the refusal only; without one the SID says who it is.
	name, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return sid.String()
	}
	if domain != "" {
		name = domain + `\` + name
	}
	return name + " (" + sid.String() + ")"
}

// The rights of an access rule that change a file or a folder (winnt.h).
const (
	fileWriteData       = 0x0002 // a folder: add a file
	fileAppendData      = 0x0004 // a folder: add a folder
	fileWriteEA         = 0x0010
	fileDeleteChild     = 0x0040
	fileWriteAttributes = 0x0100
	rightDelete         = 0x00010000
	genericAll          = 0x10000000
	genericWrite        = 0x40000000

	// rightsChange: any way to change an entry, to add to a folder, to remove it or to take it over.
	rightsChange = fileWriteData | fileAppendData | fileWriteEA | fileDeleteChild | fileWriteAttributes | rightDelete |
		windows.WRITE_DAC | windows.WRITE_OWNER | genericAll | genericWrite
	// rightsReplace: the ways to put something else in the place of an entry of a folder, or of the folder itself.
	// Adding an entry, which every account may in a drive's root, is not one.
	rightsReplace = fileDeleteChild | rightDelete | windows.WRITE_DAC | windows.WRITE_OWNER | genericAll
)

// The kinds of access rule a file can have besides the plain ones: rules with a condition (winnt.h).
const (
	aceAllowedCallback = 0x9
	aceDeniedCallback  = 0xA
)

// security reads the owner and the access list of the entry at path: of the entry itself, also when it is a link
// or a junction, which has an access list of its own. Asking by name would answer for what the link leads to.
func security(path string) (*windows.SECURITY_DESCRIPTOR, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// READ_CONTROL alone asks for no content, so no other process's hold on the file stands in the way; a folder
	// opens only with the backup flag.
	h, err := windows.CreateFile(name, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	return windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
}

// othersChange says why an account other than a and the host's administrators (trusts) can change the entry at
// path; "" when none can. It reads the owner and the access list of the entry itself.
//
//   - The owner is trusted: an owner can give itself every right.
//   - No rule gives another account a right that changes the entry (rightsChange). A rule that only says what new
//     entries in a folder take over counts as well: the update creates entries there. A denial is not counted in
//     anyone's favour.
//   - A folder above: no other account can put something else in the place of an entry (rightsReplace).
func othersChange(path string, _ fs.FileInfo, a account, p part) string {
	sd, err := security(path)
	if err != nil {
		return "cannot be judged: " + err.Error()
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "cannot be judged: no owner known"
	}
	if !a.trusts(owner) {
		return "belongs to " + sidName(owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return "has no access list: every account can change it"
	}
	rights := windows.ACCESS_MASK(rightsChange)
	if p == above {
		rights = rightsReplace
		if filepath.Dir(path) == path {
			rights &^= rightDelete // a drive's root is no entry of a folder
		}
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return "cannot be judged: " + err.Error()
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE, aceDeniedCallback:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE, aceAllowedCallback:
		default:
			return fmt.Sprintf("has an access rule of a kind the agent does not read (%d)", ace.Header.AceType)
		}
		if p == above && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue // for what is created below the folder, not for the folder itself
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Mask&rights == 0 || a.trusts(sid) || template(sid) || packaged(sid) {
			continue
		}
		return "can be changed by " + sidName(sid)
	}
	return ""
}
