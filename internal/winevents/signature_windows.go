//go:build windows

package winevents

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/psewar/vordr/internal/detection"
)

var (
	wintrust          = windows.NewLazySystemDLL("wintrust.dll")
	provDataFromState = wintrust.NewProc("WTHelperProvDataFromStateData")
	signerFromChain   = wintrust.NewProc("WTHelperGetProvSignerFromChain")

	// powerShellScripts names the part of Windows that finds and checks the signature in a PowerShell script.
	powerShellScripts = windows.GUID{Data1: 0x603bcc1f, Data2: 0x4b59, Data3: 0x4e08,
		Data4: [8]byte{0xb7, 0x24, 0xd2, 0xc6, 0x29, 0x7e, 0xf3, 0x51}}
)

const (
	microsoft = "Microsoft Corporation"
	// organizationName is szOID_ORGANIZATION_NAME, checkApplicationRoot MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG:
	// the root under which Microsoft signs its programs, not only that of Windows.
	organizationName     = "2.5.4.10\x00"
	checkApplicationRoot = 0x00020000
)

// blobInfo is WINTRUST_BLOB_INFO: something to check that is no file.
type blobInfo struct {
	size        uint32
	subject     windows.GUID
	displayName *uint16
	memObject   uint32
	pMemObject  *byte
	memSigned   uint32
	pMemSigned  *byte
}

// providerSigner is CRYPT_PROVIDER_SGNR, providerCert the start of CRYPT_PROVIDER_CERT.
type providerSigner struct {
	size            uint32
	verifyAsOf      windows.Filetime
	certs           uint32
	chain           *providerCert
	signerType      uint32
	signer          uintptr
	err             uint32
	counterSigners  uint32
	pCounterSigners uintptr
	chainContext    *windows.CertChainContext
}

type providerCert struct {
	size uint32
	cert *windows.CertContext
}

// newVerifier is nil on a Windows that lacks what it needs.
func newVerifier() verifier {
	if provDataFromState.Find() != nil || signerFromChain.Find() != nil {
		return nil
	}
	return verifySignature
}

// verifySignature lets Windows check the signature in a script, as for a file, from the bytes alone. It asks for no
// revocation list: the agent opens no connection for it (ADR-0268).
func verifySignature(content []byte) string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name, err := windows.UTF16PtrFromString("script.ps1")
	if err != nil || len(content) == 0 {
		return ""
	}
	blob := blobInfo{subject: powerShellScripts, displayName: name, memObject: uint32(len(content)), pMemObject: &content[0]}
	blob.size = uint32(unsafe.Sizeof(blob))
	data := windows.WinTrustData{UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_NONE,
		UnionChoice: windows.WTD_CHOICE_BLOB, FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&blob),
		StateAction: windows.WTD_STATEACTION_VERIFY,
		ProvFlags:   windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_DISABLE_MD2_MD4}
	data.Size = uint32(unsafe.Sizeof(data))
	action := windows.WINTRUST_ACTION_GENERIC_VERIFY_V2
	signer := ""
	if windows.WinVerifyTrustEx(windows.InvalidHWND, &action, &data) == nil && isMicrosoft(data.StateData) {
		signer = detection.SignerMicrosoft
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &action, &data) // frees the state; there is nothing to do about a failure
	return signer
}

// isMicrosoft says whether the signer of a valid signature is Microsoft: its certificate names it, and leads to a root
// that Windows itself knows as Microsoft's. The roots the computer trusts do not matter, so none that somebody added
// passes, nor a certificate Microsoft sells or gives to others.
func isMicrosoft(state windows.Handle) bool {
	prov, _, _ := provDataFromState.Call(uintptr(state))
	if prov == 0 {
		return false
	}
	p, _, _ := signerFromChain.Call(prov, 0, 0, 0)
	if p == 0 {
		return false
	}
	s := *(**providerSigner)(unsafe.Pointer(&p))
	if s.certs == 0 || s.chain == nil || s.chain.cert == nil || s.chainContext == nil {
		return false
	}
	var name [128]uint16
	oid := []byte(organizationName)
	windows.CertGetNameString(s.chain.cert, windows.CERT_NAME_ATTR_TYPE, 0, unsafe.Pointer(&oid[0]), &name[0], uint32(len(name)))
	if windows.UTF16ToString(name[:]) != microsoft {
		return false
	}
	para := windows.CertChainPolicyPara{Flags: checkApplicationRoot}
	para.Size = uint32(unsafe.Sizeof(para))
	var status windows.CertChainPolicyStatus
	status.Size = uint32(unsafe.Sizeof(status))
	return windows.CertVerifyCertificateChainPolicy(windows.CERT_CHAIN_POLICY_MICROSOFT_ROOT, s.chainContext, &para, &status) == nil &&
		status.Error == 0
}
