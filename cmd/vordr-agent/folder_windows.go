//go:build windows

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The folders of the service on this machine (ADR-0283): what Windows says about a folder, and how a folder gets its
// rights. The rule is in folder_check.go. Owner and rights are read and set through the Windows API: no program is
// started and no program's text is read.

// systemFolders is the folder check on this machine.
func systemFolders() folderCheck {
	return folderCheck{trusted: machineAccounts(), read: readFolderFacts, list: listFolder, name: accountName,
		max: maxFolderEntries}
}

// The entry kinds with a condition (winnt.h): read as the plain kinds, as if the condition held.
const (
	accessAllowedCallbackACE = 9
	accessDeniedCallbackACE  = 10
)

// readFolderFacts asks Windows about the entry at path: whether it is a folder or a link, whom it belongs to and who
// may do what. Everything is asked of one open entry, so nothing can be swapped between the answers; the open takes
// the entry itself, not what a link points at, and asks for no access to its content, so that a file the running
// agent holds open is read as well.
func readFolderFacts(path string) (folderFacts, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return folderFacts{}, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	// A missing entry is a state, and the open is what says it: a look before it would not hold until the open.
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return folderFacts{}, nil
	}
	if err != nil {
		return folderFacts{}, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return folderFacts{}, err
	}
	f := folderFacts{Exists: true, Dir: info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
		Link: info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0}
	if f.Link {
		return f, nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return folderFacts{}, err
	}
	defer runtime.KeepAlive(sd) // owner and access list point into it
	owner, _, err := sd.Owner()
	if err != nil {
		return folderFacts{}, err
	}
	if owner != nil {
		f.Owner = owner.String()
	}
	list, _, err := sd.DACL()
	// ERROR_OBJECT_NOT_FOUND is how this call says that the entry has no access list.
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && list == nil) {
		f.NoList = true
		return f, nil
	}
	if err != nil {
		return folderFacts{}, err
	}
	for i := range uint32(list.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &ace); err != nil {
			return folderFacts{}, err
		}
		e := accessEntry{Raw: ace.Header.AceType, InheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, accessAllowedCallbackACE:
			e.Kind = accessAllows
		case windows.ACCESS_DENIED_ACE_TYPE, accessDeniedCallbackACE:
			e.Kind = accessDenies
		default:
			e.Kind = accessUnknown // another layout: neither its rights nor its account are read
		}
		if e.Kind != accessUnknown {
			e.Rights = uint32(ace.Mask)
			e.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		f.Entries = append(f.Entries, e)
	}
	return f, nil
}

func listFolder(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names, nil
}

// accountName is the name Windows has for a SID, for the report; "" when it has none (an account that is gone, a
// domain that does not answer): the SID alone then says who.
func accountName(sid string) string {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return ""
	}
	name, domain, _, err := s.LookupAccount("")
	if err != nil {
		return ""
	}
	if domain == "" {
		return name
	}
	return domain + `\` + name
}

// sddl writes the rights as Windows reads them: the owner, and an access list that takes nothing from the folder
// above (P) and hands every entry down to files and folders (OICI).
func (r folderRights) sddl() string {
	var b strings.Builder
	b.WriteString("O:" + r.owner + "D:PAI")
	for _, sid := range r.full {
		b.WriteString("(A;OICI;FA;;;" + sid + ")")
	}
	for _, sid := range r.read {
		b.WriteString("(A;OICI;0x1200a9;;;" + sid + ")") // FILE_GENERIC_READ and FILE_GENERIC_EXECUTE
	}
	return b.String()
}

// take makes the folder the agent's. A missing one is created with its rights in the same call, level by level, so
// that it never has the rights the folder above would hand down. One that is there is looked at again, as at the
// start of install-service, and refused with what was found; a closed one then gets its rights again, and everything
// in it only those. It changes nothing before the look has passed.
func (c folderCheck) take(f serviceFolder) error {
	path := filepath.Clean(f.path)
	if found := c.inspect(path); len(found) > 0 {
		return c.refused(found)
	}
	sd, err := windows.SecurityDescriptorFromString(f.rights.sddl())
	if err != nil {
		return fmt.Errorf("rights for %s: %w", path, err)
	}
	var missing []string
	for p := path; ; p = filepath.Dir(p) {
		facts, err := c.read(p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if facts.Exists {
			break
		}
		if p == filepath.Dir(p) {
			return fmt.Errorf("%s: no such volume", p)
		}
		missing = append(missing, p)
	}
	there := len(missing) == 0 // it was there, or turns out to be
	for _, p := range slices.Backward(missing) {
		created, err := makeFolder(p, sd)
		if err != nil {
			return fmt.Errorf("creating %s: %w", p, err)
		}
		there = there || !created
	}
	if !there {
		return nil
	}
	if len(missing) > 0 {
		// Someone created it between the look and the create: it is theirs, and judged as any folder that is there.
		if found := c.inspect(path); len(found) > 0 {
			return c.refused(found)
		}
	}
	if !f.closed {
		return nil
	}
	return closeFolder(path, sd)
}

// refused is a step's error for a folder that is not taken: the first finding with its code, and how many more.
func (c folderCheck) refused(found []folderFinding) error {
	more := ""
	if len(found) > 1 {
		more = fmt.Sprintf(", and %d more", len(found)-1)
	}
	return fmt.Errorf("%s: %s%s", found[0].Problem, c.state(found[0]), more)
}

// makeFolder creates one folder with sd as its owner and rights; created is false when a folder was there already.
func makeFolder(path string, sd *windows.SECURITY_DESCRIPTOR) (created bool, err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	err = windows.CreateDirectory(p, &sa)
	// ERROR_ALREADY_EXISTS: created by someone else since the look. No look rules that out; the caller judges what is
	// there now.
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return false, nil
	}
	return err == nil, err
}

// closeFolder gives a folder that is there the access list of sd, cut off from the folder above, and leaves every
// entry in it with what the folder hands down and nothing of its own: a right someone once gave on a single file, to
// read the identity key for example, is gone. The owner stays: inspect has found it to be a trusted account.
func closeFolder(path string, sd *windows.SECURITY_DESCRIPTOR) error {
	list, _, err := sd.DACL()
	if err != nil || list == nil {
		// Never a nil list: Windows reads it as "everyone may do everything".
		return fmt.Errorf("no access list to set on %s", path)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, list, nil); err != nil {
		return fmt.Errorf("rights of %s: %w", path, err)
	}
	inherit := emptyAccessList()
	return filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil // gone since it was listed: the running agent's own file
		case err != nil:
			return err
		case p == path:
			return nil
		case d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0:
			// inspect found no link, and only an administrator can have put one there since: not followed.
			return fmt.Errorf("%s became a link", p)
		}
		err = windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, inherit, nil)
		// Gone between the listing and this call: a race with the running agent that no look can rule out.
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("rights of %s: %w", p, err)
		}
		return nil
	})
}

// emptyAccessList is an access list without entries (winnt.h: revision 2, 8 bytes long, no entry). Set on a file
// together with "inherit again", it leaves the file with what its folder hands down. It is no nil list.
func emptyAccessList() *windows.ACL {
	return (*windows.ACL)(unsafe.Pointer(&[8]byte{2, 0, 8, 0, 0, 0, 0, 0}))
}
