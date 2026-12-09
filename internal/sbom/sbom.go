// Package sbom reads an SBOM file: which format it is, which product it
// describes, and which components it lists.
//
// The components are matched against vulnerability data by package scan,
// which reads SBOMs too. This package sits in front of it for three reasons:
//
//   - It accepts an SBOM under any file name, in any supported format.
//   - It counts the components that cannot be identified at all, so that the
//     tool can say honestly what it could not check.
//   - It hands the scanner each component under the name vulnerability
//     databases file it under. A scanner that reads an SBOM directly looks a
//     component up by its display name. That misses a component whose display
//     name is not its package name, and it misses most operating-system
//     packages: an SBOM lists the installed package ("libc6"), while Debian
//     and Alpine advisories are filed under the source package ("glibc").
package sbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/purl"
	spdxjson "github.com/spdx/tools-golang/json"
	"github.com/spdx/tools-golang/rdf"
	"github.com/spdx/tools-golang/spdx"
	"github.com/spdx/tools-golang/tagvalue"
	spdxyaml "github.com/spdx/tools-golang/yaml"

	"github.com/Ehceyn/reportable/internal/model"
)

// Format is a supported SBOM file format.
type Format string

const (
	CycloneDXJSON Format = "CycloneDX JSON"
	CycloneDXXML  Format = "CycloneDX XML"
	SPDXJSON      Format = "SPDX JSON"
	SPDXTagValue  Format = "SPDX tag-value"
	SPDXYAML      Format = "SPDX YAML"
	SPDXRDF       Format = "SPDX RDF"
)

// Info describes an SBOM file.
type Info struct {
	Path           string
	Format         Format
	ProductName    string
	ProductVersion string
	// Total is the number of components listed, not counting the product itself.
	Total int
	// Skipped lists the components that cannot be looked up at all, with the
	// reason for each.
	Skipped []Skipped
	// SourceUnknown is the number of Debian, Ubuntu and Alpine packages that
	// had to be looked up by their installed name, because the SBOM says
	// nowhere which source packages its components were built from. A
	// vulnerability filed under a differently named source package is not
	// found for them.
	SourceUnknown int

	lookups []lookup
}

// Skipped is a component that cannot be looked up.
type Skipped struct {
	Component model.Component
	Reason    string
}

// Reasons a component is skipped.
const (
	ReasonNoIdentifier  = "the SBOM gives no package URL or CPE for it, so it cannot be identified"
	ReasonBadPackageURL = "its package URL is malformed or of an unknown type, so it cannot be looked up"
)

// lookup is one component in the form the scanner needs.
type lookup struct {
	name    string // the name vulnerability databases use
	version string
	purl    string // as written in the SBOM
	cpe     string
}

// component is one entry of an SBOM as written.
type component struct {
	name, version string
	purls         []string
	cpe           string
	// source is the source package, when a tool-specific property names it.
	source string
}

// ErrSPDX3 is returned for SPDX 3 documents, which are not supported yet.
var ErrSPDX3 = errors.New("SPDX 3 documents are not supported yet; export the SBOM as SPDX 2.3 or CycloneDX")

// maxSize guards against reading something that is clearly not an SBOM.
const maxSize = 512 << 20 // 512 MiB

// scannerFileName is a name under which the scanner recognises a CycloneDX
// JSON document.
const scannerFileName = "sbom.cdx.json"

// Inspect reads the SBOM at path.
func Inspect(path string) (*Info, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory, not an SBOM file", path)
	}
	if st.Size() > maxSize {
		return nil, fmt.Errorf("%s is larger than %d MiB, which is too large for an SBOM", path, maxSize>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // UTF-8 byte-order mark

	format, err := detect(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	info := &Info{Path: path, Format: format}
	var components []component
	switch format {
	case CycloneDXJSON:
		components, err = info.readCycloneDX(data, cdx.BOMFileFormatJSON)
	case CycloneDXXML:
		components, err = info.readCycloneDX(data, cdx.BOMFileFormatXML)
	case SPDXJSON:
		components, err = info.readSPDX(data, spdxjson.Read)
	case SPDXTagValue:
		components, err = info.readSPDX(data, tagvalue.Read)
	case SPDXYAML:
		components, err = info.readSPDX(data, spdxyaml.Read)
	case SPDXRDF:
		components, err = info.readSPDX(data, rdf.Read)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: cannot read as %s: %w", path, format, err)
	}

	info.Total = len(components)
	info.classify(components)
	sort.SliceStable(info.Skipped, func(a, b int) bool {
		x, y := info.Skipped[a].Component, info.Skipped[b].Component
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		return x.Version < y.Version
	})
	return info, nil
}

// classify sorts the components into those that can be looked up, and under
// which name, and those that cannot.
func (i *Info) classify(components []component) {
	osPackages, withSource := 0, 0
	seen := map[lookup]struct{}{}
	add := func(l lookup) {
		if _, dup := seen[l]; !dup {
			seen[l] = struct{}{}
			i.lookups = append(i.lookups, l)
		}
	}

	for _, c := range components {
		shown := model.Component{Name: c.name, Version: c.version, Source: i.Path}
		if len(c.purls) == 0 && c.cpe == "" {
			i.Skipped = append(i.Skipped, Skipped{shown, ReasonNoIdentifier})
			continue
		}

		usable, unsupported := 0, ""
		for _, raw := range c.purls {
			p, err := purl.FromString(raw)
			if err != nil || p.Name == "" {
				continue
			}
			if reason := uncovered(p); reason != "" {
				unsupported = reason
				continue
			}
			usable++

			name := p.Name
			if hasSourcePackages(p.Type) {
				osPackages++
				if source := sourcePackage(p, c.source); source != "" {
					withSource++
					name = source
				}
			}
			version := p.Version
			if version == "" {
				version = c.version
			}
			add(lookup{name: name, version: version, purl: scannerPURL(p, raw)})
		}
		if usable > 0 {
			continue
		}
		if c.cpe != "" {
			// A CPE alone cannot be looked up, but the component is passed
			// on so that it is reported with the others that could not be.
			add(lookup{name: c.name, version: c.version, cpe: c.cpe})
			continue
		}
		shown.PURL = c.purls[0]
		if unsupported != "" {
			i.Skipped = append(i.Skipped, Skipped{shown, unsupported})
			continue
		}
		i.Skipped = append(i.Skipped, Skipped{shown, ReasonBadPackageURL})
	}

	// A tool that records source packages does so only where the source has
	// a different name. So when a document names a source for at least one
	// package, the others can be taken to be their own source. When it names
	// none, nothing is known about any of them.
	if withSource == 0 {
		i.SourceUnknown = osPackages
	}
}

// uncovered returns the reason a well-formed package URL must not be handed
// to the scanner, or "". The scanner takes every "apk" package for an Alpine
// package. Other distributions use the format too (OpenWrt, for one), and
// looking their packages up among Alpine's would compare unrelated versions.
func uncovered(p purl.PackageURL) string {
	if p.Type != purl.TypeApk || p.Namespace == "" {
		return ""
	}
	switch strings.ToLower(p.Namespace) {
	case "alpine", "wolfi", "chainguard":
		return ""
	}
	return "its package URL names a distribution (" + p.Namespace + ") other than Alpine, Wolfi or Chainguard, which the OSV database does not cover"
}

// hasSourcePackages reports whether vulnerability databases file packages of
// this type under their source package and the scanner can match them.
func hasSourcePackages(purlType string) bool {
	return purlType == purl.TypeDebian || purlType == purl.TypeApk
}

// sourcePackage returns the source package of an operating-system package,
// or "" when the SBOM does not say. Tools record it in different places:
// osv-scanner in the "source" (Debian) and "origin" (Alpine) qualifiers, Syft
// in the "upstream" qualifier, Trivy and Syft in component properties.
func sourcePackage(p purl.PackageURL, fromProperty string) string {
	keys := []string{purl.Source, "upstream"}
	if p.Type == purl.TypeApk {
		keys = []string{purl.Origin, "upstream"}
	}
	for _, key := range keys {
		for _, q := range p.Qualifiers {
			if q.Key != key || q.Value == "" {
				continue
			}
			// Syft writes "name@version" when the versions differ too.
			name, _, _ := strings.Cut(q.Value, "@")
			if name = strings.TrimSpace(name); name != "" {
				return name
			}
		}
	}
	return strings.TrimSpace(fromProperty)
}

// scannerPURL returns the package URL to hand to the scanner. It is the one
// from the SBOM, except that the release of a Debian or Ubuntu package is
// rewritten into the form the scanner maps to the vulnerability database's
// release names.
//
// Tools write the release in several ways ("debian-12", "debian-12.1",
// "bookworm"). The database knows Debian releases by their major number and
// Ubuntu releases by "YY.MM". Anything else, such as the point release
// "12.1" that Syft writes, names a release the database does not have, and a
// lookup for it finds nothing at all.
func scannerPURL(p purl.PackageURL, raw string) string {
	if p.Type != purl.TypeDebian {
		return raw
	}
	at := -1
	for n, q := range p.Qualifiers {
		if q.Key == purl.Distro {
			at = n
			break
		}
	}
	if at < 0 {
		return raw // no release given: the lookup covers every release
	}
	distro := strings.ToLower(strings.TrimSpace(p.Qualifiers[at].Value))

	family := strings.ToLower(p.Namespace)
	if family != "debian" && family != "ubuntu" {
		switch {
		case strings.HasPrefix(distro, "debian"):
			family = "debian"
		case strings.HasPrefix(distro, "ubuntu"):
			family = "ubuntu"
		default:
			return raw // another distribution; the scanner will say so
		}
	}

	release := distro
	if cut := strings.LastIndex(distro, "-"); cut >= 0 {
		release = distro[cut+1:]
	}
	value := ""
	switch family {
	case "debian":
		if major := leadingDigits(release); major != "" {
			value = "debian-" + major
		} else if major, ok := debianReleases[release]; ok {
			value = "debian-" + major
		}
	case "ubuntu":
		if m := ubuntuVersion.FindString(release); m != "" {
			value = "ubuntu-" + m
		} else if version, ok := ubuntuReleases[release]; ok {
			value = "ubuntu-" + version
		}
	}

	out := p
	out.Qualifiers = append(purl.Qualifiers(nil), p.Qualifiers...)
	if value == "" {
		// A release this tool does not know ("sid", "testing"). Leaving it
		// out makes the lookup cover every release, which can flag too much
		// but cannot miss anything.
		out.Qualifiers = append(out.Qualifiers[:at], out.Qualifiers[at+1:]...)
	} else {
		out.Qualifiers[at].Value = value
	}
	return out.String()
}

func leadingDigits(s string) string {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	return s[:end]
}

var ubuntuVersion = regexp.MustCompile(`^\d{2}\.\d{2}`)

// debianReleases maps Debian code names to release numbers.
var debianReleases = map[string]string{
	"squeeze": "6", "wheezy": "7", "jessie": "8", "stretch": "9", "buster": "10",
	"bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14", "duke": "15",
}

// ubuntuReleases maps Ubuntu code names to versions.
var ubuntuReleases = map[string]string{
	"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04",
	"jammy": "22.04", "kinetic": "22.10", "lunar": "23.04", "mantic": "23.10",
	"noble": "24.04", "oracular": "24.10", "plucky": "25.04", "questing": "25.10",
	"resolute": "26.04",
}

// sourceProperties are the CycloneDX component properties in which tools
// record the source package.
var sourceProperties = map[string]struct{}{
	"aquasecurity:trivy:SrcName":  {},
	"syft:metadata:source":        {},
	"syft:metadata:originPackage": {},
}

// Prepare writes the components that can be looked up into a new temporary
// directory, as a CycloneDX document for the scanner, each under the name
// vulnerability databases use. The caller must call cleanup when done.
func (i *Info) Prepare() (path string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "reportable-sbom-")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }

	list := make([]cdx.Component, 0, len(i.lookups))
	for n, l := range i.lookups {
		list = append(list, cdx.Component{
			BOMRef:     "component-" + strconv.Itoa(n+1),
			Type:       cdx.ComponentTypeLibrary,
			Name:       l.name,
			Version:    l.version,
			PackageURL: l.purl,
			CPE:        l.cpe,
		})
	}
	bom := cdx.NewBOM()
	bom.Components = &list

	var buf bytes.Buffer
	if err := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON).EncodeVersion(bom, cdx.SpecVersion1_6); err != nil {
		cleanup()
		return "", nil, err
	}
	path = filepath.Join(dir, scannerFileName)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

// Lookups is the number of distinct components handed to the scanner.
func (i *Info) Lookups() int { return len(i.lookups) }

// detect works out the format from the file's content, not its name.
func detect(data []byte) (Format, error) {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 {
		return "", errors.New("the file is empty")
	}
	head := trimmed
	if len(head) > 64<<10 {
		head = head[:64<<10]
	}

	switch trimmed[0] {
	case '{':
		var probe struct {
			BOMFormat   string          `json:"bomFormat"`
			SPDXVersion string          `json:"spdxVersion"`
			Context     json.RawMessage `json:"@context"`
		}
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return "", fmt.Errorf("not valid JSON: %w", err)
		}
		switch {
		case strings.EqualFold(probe.BOMFormat, "CycloneDX"):
			return CycloneDXJSON, nil
		case probe.SPDXVersion != "":
			return SPDXJSON, nil
		case len(probe.Context) > 0 && bytes.Contains(probe.Context, []byte("spdx.org")):
			return "", ErrSPDX3
		}
		return "", errors.New("this JSON file is neither a CycloneDX nor an SPDX document")
	case '<':
		switch {
		case bytes.Contains(head, []byte("cyclonedx.org/schema/bom")):
			return CycloneDXXML, nil
		case bytes.Contains(head, []byte("spdx.org/rdf")):
			return SPDXRDF, nil
		}
		return "", errors.New("this XML file is neither a CycloneDX nor an SPDX document")
	}

	switch {
	case hasLinePrefix(head, "SPDXVersion:"):
		return SPDXTagValue, nil
	case hasLinePrefix(head, "spdxVersion:"):
		return SPDXYAML, nil
	}
	return "", errors.New("unrecognised file; expected a CycloneDX (JSON or XML) or SPDX 2.x (JSON, tag-value, YAML or RDF) document")
}

func hasLinePrefix(data []byte, prefix string) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		if bytes.HasPrefix(bytes.TrimSpace(line), []byte(prefix)) {
			return true
		}
	}
	return false
}

func (i *Info) readCycloneDX(data []byte, format cdx.BOMFileFormat) ([]component, error) {
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(data), format).Decode(&bom); err != nil {
		return nil, err
	}
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		i.ProductName = joinGroup(bom.Metadata.Component.Group, bom.Metadata.Component.Name)
		i.ProductVersion = bom.Metadata.Component.Version
	}
	var out []component
	if bom.Components != nil {
		walkCycloneDX(*bom.Components, &out)
	}
	return out, nil
}

func walkCycloneDX(list []cdx.Component, out *[]component) {
	for _, c := range list {
		// Some tools list every file of an image next to its packages. A
		// file is not a piece of software that can have a vulnerability
		// record; the package it belongs to is listed separately.
		if (c.Type == cdx.ComponentTypeFile || c.Type == cdx.ComponentTypeData) && c.PackageURL == "" && c.CPE == "" {
			if c.Components != nil {
				walkCycloneDX(*c.Components, out)
			}
			continue
		}
		entry := component{
			name:    joinGroup(c.Group, c.Name),
			version: c.Version,
			cpe:     strings.TrimSpace(c.CPE),
		}
		if p := strings.TrimSpace(c.PackageURL); p != "" {
			entry.purls = []string{p}
		}
		if c.Properties != nil {
			for _, prop := range *c.Properties {
				if _, ok := sourceProperties[prop.Name]; ok && entry.source == "" {
					entry.source = strings.TrimSpace(prop.Value)
				}
			}
		}
		*out = append(*out, entry)
		if c.Components != nil {
			walkCycloneDX(*c.Components, out)
		}
	}
}

func joinGroup(group, name string) string {
	if group == "" {
		return name
	}
	return group + ":" + name
}

func (i *Info) readSPDX(data []byte, read func(io.Reader) (*spdx.Document, error)) ([]component, error) {
	doc, err := read(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("empty document")
	}

	// The package the document "describes" is the product itself.
	described := map[string]struct{}{}
	for _, rel := range doc.Relationships {
		if rel == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(rel.Relationship), "DESCRIBES") &&
			string(rel.RefA.ElementRefID) == "DOCUMENT" {
			described[string(rel.RefB.ElementRefID)] = struct{}{}
		}
	}

	var out []component
	for _, p := range doc.Packages {
		if p == nil {
			continue
		}
		if _, isProduct := described[string(p.PackageSPDXIdentifier)]; isProduct {
			if i.ProductName == "" {
				i.ProductName = p.PackageName
				i.ProductVersion = p.PackageVersion
			}
			continue
		}
		entry := component{name: p.PackageName, version: p.PackageVersion}
		// Trivy records the source package as "built package from: NAME VERSION".
		if from, ok := strings.CutPrefix(strings.TrimSpace(p.PackageSourceInfo), "built package from:"); ok {
			if fields := strings.Fields(from); len(fields) > 0 {
				entry.source = fields[0]
			}
		}
		for _, ref := range p.PackageExternalReferences {
			if ref == nil {
				continue
			}
			locator := strings.TrimSpace(ref.Locator)
			if locator == "" {
				continue
			}
			// The reference type is "purl" or "cpe23Type" in most formats
			// and a URL ending in the same word in RDF.
			kind := strings.ToLower(ref.RefType)
			switch {
			case strings.HasSuffix(kind, "purl"):
				entry.purls = append(entry.purls, locator)
			case strings.Contains(kind, "cpe") && entry.cpe == "":
				entry.cpe = locator
			}
		}
		out = append(out, entry)
	}
	if i.ProductName == "" {
		i.ProductName = doc.DocumentName
	}
	return out, nil
}

// WriteCycloneDX writes a minimal CycloneDX 1.6 JSON SBOM listing components.
// It is used when the tool scanned a directory or image and the user asked
// for the resulting component list to be kept as a file.
func WriteCycloneDX(w io.Writer, productName, productVersion, toolVersion string, components []model.Component, now time.Time) error {
	sorted := append([]model.Component(nil), components...)
	sortComponents(sorted)

	list := make([]cdx.Component, 0, len(sorted))
	seen := map[string]struct{}{}
	for _, c := range sorted {
		if _, dup := seen[c.Key()]; dup {
			continue
		}
		seen[c.Key()] = struct{}{}
		ref := c.PURL
		if ref == "" {
			ref = c.Name + "@" + c.Version
		}
		list = append(list, cdx.Component{
			BOMRef:     ref,
			Type:       cdx.ComponentTypeLibrary,
			Name:       c.Name,
			Version:    c.Version,
			PackageURL: c.PURL,
		})
	}

	bom := cdx.NewBOM()
	bom.Metadata = &cdx.Metadata{
		Timestamp: now.UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{
			Components: &[]cdx.Component{{
				Type:    cdx.ComponentTypeApplication,
				Name:    "reportable",
				Version: toolVersion,
			}},
		},
	}
	if productName != "" {
		bom.Metadata.Component = &cdx.Component{
			BOMRef:  "product",
			Type:    cdx.ComponentTypeApplication,
			Name:    productName,
			Version: productVersion,
		}
	}
	bom.Components = &list

	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.EncodeVersion(bom, cdx.SpecVersion1_6)
}

func sortComponents(cs []model.Component) {
	sort.SliceStable(cs, func(a, b int) bool {
		if cs[a].Name != cs[b].Name {
			return cs[a].Name < cs[b].Name
		}
		return cs[a].Version < cs[b].Version
	})
}
