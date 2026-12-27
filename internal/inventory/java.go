package inventory

import (
	"archive/zip"
	"bufio"
	"bytes"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxNestedArchive = 64 << 20 // one jar inside a Spring Boot jar or a war, read into memory
	maxNestedPerFile = 2000     // jars inside one archive
	maxPomProperties = 64 << 10
)

type mavenArtifact struct{ group, artifact, version string }

func (a mavenArtifact) name() string { return a.group + ":" + a.artifact }

// readJava reads the Maven artifacts in the Java archives of a folder (ADR-0247): each *.jar and *.war, and the jars
// inside them (BOOT-INF/lib, WEB-INF/lib, lib), from the META-INF/maven/<group>/<artifact>/pom.properties Maven
// writes into every archive it builds. An archive's own artifact, the one its file name starts with, is direct; what
// was shaded into it or packed inside carries it in Via. Archives built without Maven's properties are not seen.
// Nothing is run or unpacked to disk.
func readJava(loc *Location) {
	entries, err := os.ReadDir(loc.Path)
	if err != nil {
		loc.Code = CodeUnreadable
		return
	}
	c := newCollector(loc)
	for i, e := range entries {
		if i >= maxGoFiles {
			break
		}
		if !e.Type().IsRegular() || !isJavaArchive(e.Name()) {
			continue
		}
		zr, done, err := openArchive(filepath.Join(loc.Path, e.Name()))
		if err != nil {
			continue
		}
		top, nested := archiveArtifacts(zr, true)
		done()
		own, ok := ownArtifact(e.Name(), top)
		via := strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".jar"), ".war")
		if ok {
			c.add(Package{Name: own.name(), Version: own.version, Direct: true})
			via = own.name()
		}
		for _, a := range append(top, nested...) {
			if ok && a == own {
				continue
			}
			c.add(Package{Name: a.name(), Version: a.version, Via: via})
		}
	}
}

func isJavaArchive(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".jar") || strings.HasSuffix(n, ".war")
}

// archiveArtifacts lists the artifacts whose pom.properties the archive holds and, with descend, those of the jars in
// its library folders, one level down.
func archiveArtifacts(zr *zip.Reader, descend bool) (top, nested []mavenArtifact) {
	inner := 0
	for _, f := range zr.File {
		switch {
		case isPomProperties(f.Name):
			if a, ok := readPomProperties(f); ok {
				top = append(top, a)
			}
		case descend && isNestedJar(f.Name) && inner < maxNestedPerFile && f.UncompressedSize64 <= maxNestedArchive:
			inner++
			rc, err := f.Open()
			if err != nil {
				continue
			}
			raw, err := io.ReadAll(io.LimitReader(rc, maxNestedArchive))
			_ = rc.Close()
			if err != nil {
				continue
			}
			if nr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw))); err == nil {
				in, _ := archiveArtifacts(nr, false)
				nested = append(nested, in...)
			}
		}
	}
	return top, nested
}

func isPomProperties(name string) bool {
	parts := strings.Split(name, "/")
	return len(parts) == 5 && parts[0] == "META-INF" && parts[1] == "maven" && parts[4] == "pom.properties"
}

func isNestedJar(name string) bool {
	dir, file := path.Split(name)
	return strings.HasSuffix(strings.ToLower(file), ".jar") &&
		(dir == "BOOT-INF/lib/" || dir == "WEB-INF/lib/" || dir == "lib/")
}

func readPomProperties(f *zip.File) (mavenArtifact, bool) {
	rc, err := f.Open()
	if err != nil {
		return mavenArtifact{}, false
	}
	defer rc.Close()
	var a mavenArtifact
	sc := bufio.NewScanner(io.LimitReader(rc, maxPomProperties))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "groupId":
			a.group = strings.TrimSpace(value)
		case "artifactId":
			a.artifact = strings.TrimSpace(value)
		case "version":
			a.version = strings.TrimSpace(value)
		}
	}
	return a, a.group != "" && a.artifact != "" && a.version != ""
}

// ownArtifact: the artifact the archive's file name starts with ("example-web-2.1.0.jar" is example-web), the longest
// such artifactId when several do.
func ownArtifact(file string, arts []mavenArtifact) (mavenArtifact, bool) {
	var best mavenArtifact
	found := false
	for _, a := range arts {
		if strings.HasPrefix(file, a.artifact) && (!found || len(a.artifact) > len(best.artifact)) {
			best, found = a, true
		}
	}
	return best, found
}

// isJavaFolder: a folder with a Java archive that holds Maven's properties or library jars, among its first
// maxGoFiles files.
func isJavaFolder(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for i, e := range entries {
		if i >= maxGoFiles {
			break
		}
		if !e.Type().IsRegular() || !isJavaArchive(e.Name()) {
			continue
		}
		zr, done, err := openArchive(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		found := false
		for _, f := range zr.File {
			if isPomProperties(f.Name) || isNestedJar(f.Name) {
				found = true
				break
			}
		}
		done()
		if found {
			return true
		}
	}
	return false
}
