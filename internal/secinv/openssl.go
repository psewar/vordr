package secinv

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"regexp"
)

// OpenSSL: the libraries and the program under the names OpenSSL builds for Windows have carried since 0.9.8.
var opensslName = regexp.MustCompile(`(?i)^(lib(ssl|crypto).*\.dll|libeay32\.dll|ssleay32\.dll|openssl\.exe)$`)

// embeddedVersion: the version OpenSSL compiles into libcrypto ("OpenSSL 3.0.13 30 Jan 2024").
var embeddedPattern = regexp.MustCompile(`OpenSSL ([0-9]+\.[0-9]+\.[0-9]+[a-z]?)\s`)

const (
	// MaxHashBytes bounds the files the inventory hashes and searches; OpenSSL's are a few megabytes.
	MaxHashBytes = 256 << 20
	chunk        = 1 << 20
	overlap      = 64
)

// embeddedVersion reads a file for the version OpenSSL compiles in, for builds without a version resource. "" when
// none is found within MaxHashBytes.
func embeddedVersion(r io.Reader) string {
	buf := make([]byte, 0, chunk+overlap)
	var read int64
	for read < MaxHashBytes {
		n, err := io.ReadFull(r, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		read += int64(n)
		if m := embeddedPattern.FindSubmatch(buf); m != nil {
			return string(m[1])
		}
		if err != nil {
			return ""
		}
		keep := buf[len(buf)-overlap:]
		buf = append(buf[:0], keep...)
	}
	return ""
}

// hashFile: SHA-256 of a file up to MaxHashBytes; "" when it is larger or cannot be read.
func hashFile(sys System, path string) string {
	f, err := sys.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxHashBytes+1))
	if err != nil || n > MaxHashBytes {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// embeddedOf opens a file and reads its embedded OpenSSL version.
func embeddedOf(sys System, path string) string {
	f, err := sys.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return embeddedVersion(f)
}
