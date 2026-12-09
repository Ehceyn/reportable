package sbom

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/osv-scalibr/purl"

	"github.com/Ehceyn/reportable/internal/model"
)

const fixtures = "../../testdata/fixtures"

func TestDetect(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    Format
	}{
		{"CycloneDX JSON", `{"bomFormat": "CycloneDX", "specVersion": "1.5"}`, CycloneDXJSON},
		{"CycloneDX JSON after blank lines", "\n\n  {\"bomFormat\": \"CycloneDX\"}", CycloneDXJSON},
		{"SPDX JSON", `{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT"}`, SPDXJSON},
		{"CycloneDX XML", `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"></bom>`, CycloneDXXML},
		{"SPDX RDF", `<?xml version="1.0"?><rdf:RDF xmlns:spdx="http://spdx.org/rdf/terms#"></rdf:RDF>`, SPDXRDF},
		{"SPDX tag-value", "SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\n", SPDXTagValue},
		{"SPDX tag-value after a comment", "# made by a tool\nSPDXVersion: SPDX-2.2\n", SPDXTagValue},
		{"SPDX YAML", "SPDXID: SPDXRef-DOCUMENT\nspdxVersion: SPDX-2.3\n", SPDXYAML},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := detect([]byte(tt.content))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("format = %q, want %q", got, tt.want)
			}
		})
	}

	for name, content := range map[string]string{
		"empty":         "  \n",
		"other JSON":    `{"name": "package", "version": "1.0.0"}`,
		"broken JSON":   `{"bomFormat": "CycloneDX"`,
		"other XML":     `<project><modelVersion>4.0.0</modelVersion></project>`,
		"plain text":    "hello world",
		"a JSON array":  `[{"bomFormat": "CycloneDX"}]`,
		"a lockfile":    "# This file is generated\nleft-pad@1.3.0:\n  version \"1.3.0\"\n",
		"a go.mod file": "module example.com/x\n\ngo 1.22\n",
	} {
		if got, err := detect([]byte(content)); err == nil {
			t.Errorf("%s was accepted as %s", name, got)
		}
	}
}

func TestDetectSPDX3(t *testing.T) {
	doc := `{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}`
	if _, err := detect([]byte(doc)); !errors.Is(err, ErrSPDX3) {
		t.Errorf("error = %v, want ErrSPDX3", err)
	}
	path := filepath.Join(t.TempDir(), "sbom.spdx.json")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(path); !errors.Is(err, ErrSPDX3) {
		t.Errorf("Inspect error = %v, want ErrSPDX3", err)
	}
}

func TestInspectFixtures(t *testing.T) {
	tests := []struct {
		file           string
		format         Format
		product        string
		productVersion string
		total          int
		noIdentifier   []string
	}{
		{"log4shell-cyclonedx-json/sbom.cdx.json", CycloneDXJSON, "acme-gateway", "2.4.1", 2, nil},
		{"clean-cyclonedx-xml/sbom.xml", CycloneDXXML, "acme-web", "1.0.0", 1, nil},
		{"sudo-debian-spdx-json/sbom.spdx.json", SPDXJSON, "acme-appliance", "", 1, nil},
		{"busybox-alpine-spdx-tagvalue/sbom.spdx", SPDXTagValue, "acme-sensor-firmware", "", 1, nil},
		// Only the component with no identifier at all is reported here. The
		// two with an identifier the vulnerability database does not cover
		// are reported by the scan.
		{"unidentified-components/sbom.json", CycloneDXJSON, "acme-sensor", "0.9", 4, []string{"mystery-lib"}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			info, err := Inspect(filepath.Join(fixtures, filepath.FromSlash(tt.file)))
			if err != nil {
				t.Fatal(err)
			}
			if info.Format != tt.format {
				t.Errorf("format = %q, want %q", info.Format, tt.format)
			}
			if info.ProductName != tt.product {
				t.Errorf("product = %q, want %q", info.ProductName, tt.product)
			}
			if tt.productVersion != "" && info.ProductVersion != tt.productVersion {
				t.Errorf("product version = %q, want %q", info.ProductVersion, tt.productVersion)
			}
			if info.Total != tt.total {
				t.Errorf("components = %d, want %d", info.Total, tt.total)
			}
			if got := skipped(info, ReasonNoIdentifier); got != strings.Join(tt.noIdentifier, ",") {
				t.Errorf("components without an identifier = %q, want %v", got, tt.noIdentifier)
			}
			if len(info.Skipped) != len(tt.noIdentifier) {
				t.Errorf("skipped = %+v", info.Skipped)
			}
		})
	}
}

// The format is worked out from the content, so the file can have any name,
// and a byte-order mark in front of it does no harm.
func TestInspectIgnoresFileName(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(fixtures, "log4shell-cyclonedx-json", "sbom.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "export from our build (final).txt")
	if err := os.WriteFile(path, append([]byte("\xef\xbb\xbf"), src...), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Format != CycloneDXJSON || info.Total != 2 || info.ProductName != "acme-gateway" {
		t.Errorf("info = %+v", info)
	}

	// Prepare gives the scanner a document under a name it recognises.
	prepared, cleanup, err := info.Prepare()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(prepared) != "sbom.cdx.json" {
		t.Errorf("prepared file is named %q, want sbom.cdx.json", filepath.Base(prepared))
	}
	got, err := os.ReadFile(prepared)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"bomFormat":"CycloneDX"`, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:npm/left-pad@1.3.0"} {
		if !strings.Contains(strings.ReplaceAll(string(got), " ", ""), want) {
			t.Errorf("the prepared document lacks %s:\n%s", want, got)
		}
	}
	cleanup()
	if _, err := os.Stat(filepath.Dir(prepared)); !errors.Is(err, os.ErrNotExist) {
		t.Error("cleanup left the temporary directory behind")
	}
	if _, err := os.Stat(path); err != nil {
		t.Error("cleanup removed the user's own file")
	}
}

// skipped lists the names of the components skipped for the given reason.
func skipped(info *Info, reason string) string {
	var out []string
	for _, s := range info.Skipped {
		if s.Reason == reason {
			out = append(out, s.Component.Name)
		}
	}
	return strings.Join(out, ",")
}

// inspectCycloneDX inspects a CycloneDX document with the given components.
func inspectCycloneDX(t *testing.T, components string) *Info {
	t.Helper()
	doc := `{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": [` + components + `]}`
	path := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// names lists what the scanner will be asked to look up: "name version".
func names(info *Info) string {
	var out []string
	for _, l := range info.lookups {
		out = append(out, l.name+" "+l.version)
	}
	return strings.Join(out, "; ")
}

// A component is looked up by its package URL, not by the name the SBOM
// happens to show for it.
func TestLookupUsesThePackageURL(t *testing.T) {
	info := inspectCycloneDX(t, `
	  {"type": "library", "name": "Apache Log4j Core", "version": "2.14.1 (release)", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
	  {"type": "library", "name": "Angular", "version": "17", "purl": "pkg:npm/%40angular/core@17.0.0"},
	  {"type": "library", "name": "no-version-in-purl", "version": "3.2.1", "purl": "pkg:pypi/requests"}`)
	if got, want := names(info), "log4j-core 2.14.1; core 17.0.0; requests 3.2.1"; got != want {
		t.Errorf("lookups = %q, want %q", got, want)
	}
	// The package URL itself is passed on untouched.
	if info.lookups[1].purl != "pkg:npm/%40angular/core@17.0.0" {
		t.Errorf("package URL = %q", info.lookups[1].purl)
	}
	if info.Total != 3 || len(info.Skipped) != 0 || info.SourceUnknown != 0 {
		t.Errorf("info = %+v", info)
	}
}

// Debian, Ubuntu and Alpine record vulnerabilities under the source package.
// An SBOM lists the installed packages; where it also names the source, in
// any of the ways tools do, that is the name to look up.
func TestOperatingSystemPackagesAreLookedUpBySource(t *testing.T) {
	info := inspectCycloneDX(t, `
	  {"type": "library", "name": "libc6", "version": "2.36-9+deb12u1",
	   "purl": "pkg:deb/debian/libc6@2.36-9%2Bdeb12u1?arch=amd64&distro=bookworm&source=glibc"},
	  {"type": "library", "name": "libcap-ng0", "version": "0.8.3-1+b3",
	   "purl": "pkg:deb/debian/libcap-ng0@0.8.3-1%2Bb3?arch=amd64&distro=debian-12&upstream=libcap-ng%400.8.3-1"},
	  {"type": "library", "name": "libssl3", "version": "3.0.11-1~deb12u1",
	   "purl": "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12",
	   "properties": [{"name": "aquasecurity:trivy:PkgType", "value": "debian"}, {"name": "aquasecurity:trivy:SrcName", "value": "openssl"}]},
	  {"type": "library", "name": "libcrypto3", "version": "3.1.4-r5",
	   "purl": "pkg:apk/alpine/libcrypto3@3.1.4-r5?arch=x86_64&distro=alpine-3.19.1&upstream=openssl"},
	  {"type": "library", "name": "musl-utils", "version": "1.2.4_git20230717-r4",
	   "purl": "pkg:apk/alpine/musl-utils@1.2.4_git20230717-r4?arch=x86_64&distro=alpine-3.19.1&origin=musl"},
	  {"type": "library", "name": "sudo", "version": "1.9.13p3-1+deb12u1",
	   "purl": "pkg:deb/debian/sudo@1.9.13p3-1%2Bdeb12u1?arch=amd64&distro=debian-12"},
	  {"type": "library", "name": "source-qualifier-elsewhere", "version": "1.0",
	   "purl": "pkg:npm/left-pad@1.3.0?source=not-a-source-package"}`)

	want := strings.Join([]string{
		"glibc 2.36-9+deb12u1",
		"libcap-ng 0.8.3-1+b3", // the installed version, as the scanner itself uses
		"openssl 3.0.11-1~deb12u1",
		"openssl 3.1.4-r5",
		"musl 1.2.4_git20230717-r4",
		"sudo 1.9.13p3-1+deb12u1", // no source named: it is its own source
		"left-pad 1.3.0",
	}, "; ")
	if got := names(info); got != want {
		t.Errorf("lookups:\n  %s\nwant:\n  %s", got, want)
	}
	// The document names sources, so a package without one is taken to be
	// its own source: nothing is uncertain.
	if info.SourceUnknown != 0 {
		t.Errorf("packages with unknown source = %d, want 0", info.SourceUnknown)
	}
}

// When an SBOM names no source package anywhere, the lookups by installed
// name may miss vulnerabilities, and the tool must be able to say so.
func TestSourcePackagesUnknown(t *testing.T) {
	info := inspectCycloneDX(t, `
	  {"type": "library", "name": "libc6", "version": "2.36-9+deb12u1", "purl": "pkg:deb/debian/libc6@2.36-9%2Bdeb12u1?distro=debian-12"},
	  {"type": "library", "name": "libssl3", "version": "3.0.11", "purl": "pkg:deb/ubuntu/libssl3@3.0.11?distro=ubuntu-22.04"},
	  {"type": "library", "name": "busybox", "version": "1.36.1-r15", "purl": "pkg:apk/alpine/busybox@1.36.1-r15?distro=alpine-3.19.1"},
	  {"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}`)
	if info.SourceUnknown != 3 {
		t.Errorf("packages with unknown source = %d, want the 3 operating-system packages", info.SourceUnknown)
	}
	if got, want := names(info), "libc6 2.36-9+deb12u1; libssl3 3.0.11; busybox 1.36.1-r15; left-pad 1.3.0"; got != want {
		t.Errorf("lookups = %q, want %q", got, want)
	}

	// Without operating-system packages there is nothing to be unsure about.
	if info := inspectCycloneDX(t, `{"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}`); info.SourceUnknown != 0 {
		t.Errorf("packages with unknown source = %d for an SBOM without operating-system packages", info.SourceUnknown)
	}
}

// Every component ends up somewhere: looked up, or listed as something that
// could not be. None is dropped silently.
func TestEveryComponentIsAccountedFor(t *testing.T) {
	info := inspectCycloneDX(t, `
	  {"type": "library", "name": "good", "version": "1", "purl": "pkg:npm/good@1"},
	  {"type": "library", "name": "same-again", "version": "1", "purl": "pkg:npm/good@1"},
	  {"type": "library", "name": "nothing", "version": "1"},
	  {"type": "library", "name": "broken", "version": "1", "purl": "this is not a package URL"},
	  {"type": "library", "name": "unknown-type", "version": "1", "purl": "pkg:madeup/thing@1"},
	  {"type": "library", "name": "cpe-only", "version": "9.9", "cpe": "cpe:2.3:a:acme:blob:9.9:*:*:*:*:*:*:*"},
	  {"type": "library", "name": "broken-with-cpe", "version": "2", "purl": "nonsense", "cpe": "cpe:2.3:a:acme:other:2:*:*:*:*:*:*:*"},
	  {"type": "library", "name": "generic", "version": "1.0.1f", "purl": "pkg:generic/openssl@1.0.1f"}`)

	if info.Total != 8 {
		t.Errorf("components = %d, want 8", info.Total)
	}
	if got := skipped(info, ReasonNoIdentifier); got != "nothing" {
		t.Errorf("without identifier = %q", got)
	}
	if got := skipped(info, ReasonBadPackageURL); got != "broken,unknown-type" {
		t.Errorf("with an unusable identifier = %q", got)
	}
	if len(info.Skipped) != 3 {
		t.Errorf("skipped = %+v", info.Skipped)
	}
	// The duplicate is looked up once. The components identified by a CPE
	// alone, or by a type no database covers, are passed on; the scan
	// reports them as not checked.
	if got, want := names(info), "good 1; cpe-only 9.9; broken-with-cpe 2; openssl 1.0.1f"; got != want {
		t.Errorf("lookups = %q, want %q", got, want)
	}
	if info.Lookups() != 4 {
		t.Errorf("Lookups() = %d", info.Lookups())
	}
}

func TestInspectNestedCycloneDXComponents(t *testing.T) {
	doc := `{
	  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
	  "components": [
	    {"type": "application", "group": "com.acme", "name": "service", "version": "1.0",
	     "components": [
	       {"type": "library", "name": "inner-a", "version": "1", "purl": "pkg:npm/inner-a@1"},
	       {"type": "library", "name": "inner-b", "version": "2"}
	     ]}
	  ]
	}`
	path := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Total != 3 {
		t.Errorf("components = %d, want 3 (the nested ones count)", info.Total)
	}
	if got := skipped(info, ReasonNoIdentifier); got != "com.acme:service,inner-b" {
		t.Errorf("components without an identifier = %q", got)
	}
	if info.ProductName != "" {
		t.Errorf("product = %q, want none: the document names no product", info.ProductName)
	}
}

func TestInspectSPDXYAML(t *testing.T) {
	doc := `SPDXID: SPDXRef-DOCUMENT
spdxVersion: SPDX-2.3
dataLicense: CC0-1.0
name: acme-router-image
documentNamespace: https://example.com/spdx/acme-router-1
creationInfo:
  created: "2026-12-01T00:00:00Z"
  creators:
    - "Tool: example"
packages:
  - SPDXID: SPDXRef-product
    name: acme-router
    versionInfo: "7.2"
    downloadLocation: NOASSERTION
  - SPDXID: SPDXRef-zlib
    name: zlib1g
    versionInfo: 1:1.2.13.dfsg-1
    downloadLocation: NOASSERTION
    sourceInfo: "built package from: zlib 1:1.2.13.dfsg-1"
    externalRefs:
      - referenceCategory: SECURITY
        referenceType: cpe23Type
        referenceLocator: cpe:2.3:a:zlib:zlib:1.2.13:*:*:*:*:*:*:*
      - referenceCategory: PACKAGE-MANAGER
        referenceType: purl
        referenceLocator: pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1?arch=amd64&distro=debian-12
  - SPDXID: SPDXRef-blob
    name: radio-firmware
    versionInfo: "3"
    downloadLocation: NOASSERTION
relationships:
  - spdxElementId: SPDXRef-DOCUMENT
    relationshipType: DESCRIBES
    relatedSpdxElement: SPDXRef-product
`
	path := filepath.Join(t.TempDir(), "sbom.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Format != SPDXYAML {
		t.Errorf("format = %q", info.Format)
	}
	if info.ProductName != "acme-router" || info.ProductVersion != "7.2" {
		t.Errorf("product = %q %q, want the package the document describes", info.ProductName, info.ProductVersion)
	}
	if info.Total != 2 {
		t.Errorf("components = %d, want 2 (the product itself is not a component)", info.Total)
	}
	if got := skipped(info, ReasonNoIdentifier); got != "radio-firmware" || len(info.Skipped) != 1 {
		t.Errorf("components without an identifier = %q", got)
	}
	// The package URL identifies the component; the source package comes
	// from the note Trivy leaves in an SPDX document.
	if got, want := names(info), "zlib 1:1.2.13.dfsg-1"; got != want {
		t.Errorf("lookups = %q, want %q", got, want)
	}
	if info.SourceUnknown != 0 {
		t.Errorf("packages with unknown source = %d", info.SourceUnknown)
	}
}

func TestInspectErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Inspect(dir); err == nil {
		t.Error("a directory was accepted as an SBOM")
	}
	if _, err := Inspect(filepath.Join(dir, "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: error = %v", err)
	}
	// Recognised as CycloneDX, but not a valid document.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"bomFormat": "CycloneDX", "components": "none"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(bad); err == nil {
		t.Error("a malformed CycloneDX document was accepted")
	}
}

func TestWriteCycloneDX(t *testing.T) {
	components := []model.Component{
		{Name: "zlib", Version: "1.2.11", Ecosystem: "Alpine:v3.11", PURL: "pkg:apk/alpine/zlib@1.2.11"},
		{Name: "left-pad", Version: "1.3.0", Ecosystem: "npm", PURL: "pkg:npm/left-pad@1.3.0"},
		{Name: "left-pad", Version: "1.3.0", Ecosystem: "npm", PURL: "pkg:npm/left-pad@1.3.0"}, // found twice
		{Name: "local-thing", Version: "0.1"},
	}
	var buf bytes.Buffer
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if err := WriteCycloneDX(&buf, "acme-gateway", "2.4.1", "0.1.0", components, now); err != nil {
		t.Fatal(err)
	}

	// What was written must be an SBOM this tool reads back.
	path := filepath.Join(t.TempDir(), "out.cdx.json")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(path)
	if err != nil {
		t.Fatalf("the written SBOM cannot be read back: %v\n%s", err, buf.String())
	}
	if info.Format != CycloneDXJSON || info.ProductName != "acme-gateway" || info.ProductVersion != "2.4.1" {
		t.Errorf("info = %+v", info)
	}
	if info.Total != 3 {
		t.Errorf("components = %d, want 3 (the duplicate is written once)", info.Total)
	}
	if got := skipped(info, ReasonNoIdentifier); got != "local-thing" || len(info.Skipped) != 1 {
		t.Errorf("components without an identifier = %q", got)
	}
	for _, want := range []string{`"specVersion": "1.6"`, `"timestamp": "2026-12-09T12:00:00Z"`, `"purl": "pkg:npm/left-pad@1.3.0"`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("the written SBOM lacks %s", want)
		}
	}

	// The same input always gives the same file, so it can be committed
	// without spurious changes.
	var again bytes.Buffer
	reversed := []model.Component{components[3], components[2], components[1], components[0]}
	if err := WriteCycloneDX(&again, "acme-gateway", "2.4.1", "0.1.0", reversed, now); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stripSerial(buf.Bytes()), stripSerial(again.Bytes())) {
		t.Error("the order of the input changes the written SBOM")
	}
}

// stripSerial removes the serial-number line, which is random by design.
func stripSerial(b []byte) []byte {
	var out [][]byte
	for _, line := range bytes.Split(b, []byte("\n")) {
		if !bytes.Contains(line, []byte(`"serialNumber"`)) {
			out = append(out, line)
		}
	}
	return bytes.Join(out, []byte("\n"))
}

// The release of a Debian or Ubuntu package is written in many ways. Each
// must reach the scanner in the one form it maps to a release the
// vulnerability database has; a release it does not have matches nothing.
func TestDistributionReleaseIsNormalised(t *testing.T) {
	tests := []struct {
		in   string
		want string // the distro qualifier handed to the scanner; "" for none
	}{
		{"pkg:deb/debian/libc6@2.36?distro=debian-12", "debian-12"},
		{"pkg:deb/debian/libc6@2.36?distro=debian-12.1", "debian-12"}, // Syft
		{"pkg:deb/debian/libc6@2.36?distro=bookworm", "debian-12"},    // osv-scanner
		{"pkg:deb/debian/libc6@2.36?distro=debian-bookworm", "debian-12"},
		{"pkg:deb/debian/libc6@2.36?distro=Debian-11.8", "debian-11"},
		{"pkg:deb/debian/libc6@2.36?distro=12", "debian-12"},
		{"pkg:deb/debian/libc6@2.36?distro=debian-sid", ""},     // unknown: cover every release
		{"pkg:deb/debian/libc6@2.36?distro=debian-testing", ""}, //
		{"pkg:deb/debian/libc6@2.36?arch=amd64", ""},
		{"pkg:deb/ubuntu/libc6@2.35?distro=ubuntu-22.04", "ubuntu-22.04"},
		{"pkg:deb/ubuntu/libc6@2.35?distro=ubuntu-22.04.3", "ubuntu-22.04"},
		{"pkg:deb/ubuntu/libc6@2.35?distro=jammy", "ubuntu-22.04"},
		{"pkg:deb/ubuntu/libc6@2.35?distro=ubuntu-23.10", "ubuntu-23.10"},
		{"pkg:deb/ubuntu/libc6@2.35?distro=ubuntu-devel", ""},
		// The distribution can be told from the qualifier when the
		// namespace does not say.
		{"pkg:deb/libc6@2.36?distro=debian-12.4", "debian-12"},
		// Another distribution is left alone; the scan reports it.
		{"pkg:deb/raspbian/libc6@2.36?distro=raspbian-12.1", "raspbian-12.1"},
	}
	for _, tt := range tests {
		p, err := purl.FromString(tt.in)
		if err != nil {
			t.Fatalf("%s: %v", tt.in, err)
		}
		out, err := purl.FromString(scannerPURL(p, tt.in))
		if err != nil {
			t.Fatalf("%s: the rewritten package URL is not valid: %v", tt.in, err)
		}
		got := ""
		for _, q := range out.Qualifiers {
			if q.Key == "distro" {
				got = q.Value
			}
		}
		if got != tt.want {
			t.Errorf("%s: distro = %q, want %q", tt.in, got, tt.want)
		}
		if out.Type != p.Type || out.Namespace != p.Namespace || out.Name != p.Name || out.Version != p.Version {
			t.Errorf("%s: the package itself changed: %s", tt.in, out)
		}
	}

	// Everything else in the package URL survives, and other package types
	// are passed on exactly as written.
	in := "pkg:deb/debian/libcap-ng0@0.8.3-1%2Bb3?arch=amd64&distro=debian-12.1&package-id=05218add95017dc8&upstream=libcap-ng%400.8.3-1"
	p, _ := purl.FromString(in)
	out := scannerPURL(p, in)
	for _, want := range []string{"arch=amd64", "distro=debian-12", "package-id=05218add95017dc8", "upstream=libcap-ng%400.8.3-1", "libcap-ng0@0.8.3-1%2Bb3"} {
		if !strings.Contains(out, want) {
			t.Errorf("the rewritten package URL %s lacks %s", out, want)
		}
	}
	if strings.Contains(out, "12.1") {
		t.Errorf("the point release survived: %s", out)
	}
	for _, same := range []string{"pkg:apk/alpine/busybox@1.36.1-r15?distro=alpine-3.19.1", "pkg:npm/left-pad@1.3.0?distro=debian-12.1", "pkg:rpm/redhat/openssl@3.0.7?distro=rhel-9.3"} {
		p, _ := purl.FromString(same)
		if got := scannerPURL(p, same); got != same {
			t.Errorf("%s was changed to %s", same, got)
		}
	}
}

// Tools such as Syft list every file of an image as a component. Files are
// not software to look up, and must not drown the components that matter.
func TestFilesAreNotComponents(t *testing.T) {
	info := inspectCycloneDX(t, `
	  {"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"},
	  {"type": "file", "name": "/etc/adduser.conf"},
	  {"type": "file", "name": "/usr/bin/bash", "version": "5.2.15"},
	  {"type": "data", "name": "model-weights"},
	  {"type": "operating-system", "name": "debian", "version": "12.1"},
	  {"type": "library", "name": "mystery-lib", "version": "0.1"}`)
	if info.Total != 3 {
		t.Errorf("components = %d, want 3: the files and the data do not count", info.Total)
	}
	// A real component without an identifier is still reported, and so is
	// an operating system: it may be exactly what a firmware SBOM is about.
	if got := skipped(info, ReasonNoIdentifier); got != "debian,mystery-lib" {
		t.Errorf("without identifier = %q", got)
	}
}

// Alpine's package format is used by other distributions too. Their packages
// must not be looked up among Alpine's.
func TestOtherDistributionsAreNotTakenForAlpine(t *testing.T) {
	info := inspectCycloneDX(t, `
	  {"type": "library", "name": "busybox", "version": "1.36.1-r2", "purl": "pkg:apk/openwrt/busybox@1.36.1-r2?arch=mips_24kc"},
	  {"type": "library", "name": "glibc", "version": "2.38-r10", "purl": "pkg:apk/wolfi/glibc@2.38-r10?arch=x86_64"},
	  {"type": "library", "name": "busybox", "version": "1.36.1-r15", "purl": "pkg:apk/alpine/busybox@1.36.1-r15?distro=alpine-3.19.1&origin=busybox"}`)
	if len(info.Skipped) != 1 || info.Skipped[0].Component.Name != "busybox" || !strings.Contains(info.Skipped[0].Reason, "openwrt") {
		t.Errorf("skipped = %+v", info.Skipped)
	}
	if got, want := names(info), "glibc 2.38-r10; busybox 1.36.1-r15"; got != want {
		t.Errorf("lookups = %q, want %q", got, want)
	}
}
