// Package scan finds the components inside a product and the known
// vulnerabilities that affect them.
//
// The matching itself is delegated to Google's OSV-Scanner library. It knows
// how each ecosystem names and versions its packages (Debian source packages,
// Alpine releases, Maven coordinates and so on), which is easy to get subtly
// wrong and would lead to missed vulnerabilities.
package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/google/osv-scanner/v2/pkg/osvscanner"

	"github.com/Ehceyn/reportable/internal/model"
)

// Options says what to scan. Exactly one of SBOMPath, Dir, Image and
// ImageArchive must be set.
type Options struct {
	// SBOMPath is an SBOM file whose name the scanner recognises, for example
	// "sbom.cdx.json" or "sbom.spdx.json". Use package sbom to prepare one
	// from a file with any other name.
	SBOMPath string
	// Dir is a source directory, scanned recursively for lockfiles and manifests.
	Dir string
	// Image is a container image reference, exported with the local docker CLI.
	Image string
	// ImageArchive is a container image saved as a tar file (docker save).
	ImageArchive string

	// HTTPClient is used for every request to OSV. Nil means the default client.
	HTTPClient *http.Client
	// UserAgent is sent with requests to OSV.
	UserAgent string
	// Logger receives the scanner's own log output. Nil discards it.
	Logger *slog.Logger
}

// Match is one vulnerability record that affects one component.
type Match struct {
	Component model.Component
	// IDs holds every identifier of the vulnerability: the advisory's own ID,
	// its aliases and the upstream IDs it was derived from. A distribution
	// advisory can cover several CVEs, so this can name more than one.
	IDs      []string
	Summary  string
	Severity string
}

// Result is the outcome of a scan.
type Result struct {
	// Components are all components the scanner found.
	Components []model.Component
	// Unchecked are components that were found but could not be compared
	// against the vulnerability database, because they carry no ecosystem or
	// no version. They are a subset of Components.
	Unchecked []model.Component
	// Matches are the known vulnerabilities affecting the components.
	Matches []Match
}

// ErrNoComponents is returned when the scan target contains no components.
var ErrNoComponents = errors.New("no components found")

// The scanner library logs through a process-wide logger, so installing ours
// must not race with another scan in the same process.
var loggerMu sync.Mutex

// Run performs the scan.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// An empty configuration file stops the scanner from picking up an
	// osv-scanner.toml in the scanned tree. Such a file can tell the scanner
	// to ignore vulnerabilities, and nothing may be hidden from this check.
	cfgDir, err := os.MkdirTemp("", "reportable-scan-")
	if err != nil {
		return nil, fmt.Errorf("create temporary directory: %w", err)
	}
	defer os.RemoveAll(cfgDir)
	cfgPath := filepath.Join(cfgDir, "osv-scanner.toml")
	if err := os.WriteFile(cfgPath, nil, 0o600); err != nil {
		return nil, fmt.Errorf("write scanner configuration: %w", err)
	}

	actions := osvscanner.ScannerActions{
		ShowAllPackages:    true,
		ShowAllVulns:       true,
		ConfigOverridePath: cfgPath,
		ExperimentalScannerActions: osvscanner.ExperimentalScannerActions{
			HTTPClient:       opts.HTTPClient,
			RequestUserAgent: opts.UserAgent,
		},
	}

	loggerMu.Lock()
	defer loggerMu.Unlock()
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	osvscanner.SetLogger(logger.Handler())

	var res models.VulnerabilityResults
	switch {
	case opts.SBOMPath != "":
		abs, aerr := filepath.Abs(opts.SBOMPath)
		if aerr != nil {
			return nil, aerr
		}
		actions.LockfilePaths = []string{abs}
		res, err = osvscanner.DoScan(actions)
	case opts.Dir != "":
		actions.DirectoryPaths = []string{opts.Dir}
		actions.Recursive = true
		res, err = osvscanner.DoScan(actions)
	case opts.Image != "":
		actions.Image = opts.Image
		res, err = osvscanner.DoContainerScan(actions)
	default:
		actions.Image = opts.ImageArchive
		actions.IsImageArchive = true
		res, err = osvscanner.DoContainerScan(actions)
	}

	switch {
	case err == nil, errors.Is(err, osvscanner.ErrVulnerabilitiesFound):
		// Finding vulnerabilities is a normal outcome here, not a failure.
	case errors.Is(err, osvscanner.ErrNoPackagesFound):
		return nil, ErrNoComponents
	default:
		return nil, fmt.Errorf("scan failed: %w", err)
	}

	return convert(res), nil
}

func (o Options) validate() error {
	n := 0
	for _, s := range []string{o.SBOMPath, o.Dir, o.Image, o.ImageArchive} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return errors.New("scan: exactly one of an SBOM, a directory, an image or an image archive must be given")
	}
	return nil
}

// convert turns the scanner's result into this package's smaller model.
func convert(res models.VulnerabilityResults) *Result {
	out := &Result{}
	seen := map[string]struct{}{}

	for _, src := range res.Results {
		for _, pv := range src.Packages {
			comp := model.Component{
				Name:      pv.Package.Name,
				Version:   pv.Package.Version,
				Ecosystem: pv.Package.Ecosystem,
				PURL:      pv.Package.PURL,
				Source:    src.Source.Path,
			}
			if comp.Version == "" && pv.Package.Commit != "" {
				comp.Version = pv.Package.Commit
			}
			// For an operating-system package the scanner reports the source
			// package ("glibc"), which is what vulnerability databases use.
			// Several installed packages ("libc6", "libc-bin") can share one
			// source, so show the installed name: it is what the user's own
			// package list says, and it tells the components apart.
			if os := pv.Package.OSPackageName; os != "" {
				comp.Name = os
			} else if installed := installedName(comp.PURL); installed != "" {
				comp.Name = installed
			}

			if _, dup := seen[comp.Key()+"|"+comp.Source]; !dup {
				seen[comp.Key()+"|"+comp.Source] = struct{}{}
				out.Components = append(out.Components, comp)
				if comp.Ecosystem == "" || comp.Version == "" || NeedsRelease(comp.Ecosystem) {
					out.Unchecked = append(out.Unchecked, comp)
				}
			}

			out.Matches = append(out.Matches, matchesFor(comp, pv)...)
		}
	}

	sortComponents(out.Components)
	sortComponents(out.Unchecked)
	sort.SliceStable(out.Matches, func(i, j int) bool {
		a, b := out.Matches[i], out.Matches[j]
		if a.Component.Key() != b.Component.Key() {
			return a.Component.Key() < b.Component.Key()
		}
		return firstOr(a.IDs) < firstOr(b.IDs)
	})
	return out
}

// matchesFor builds one Match per group of aliased vulnerability records.
func matchesFor(comp model.Component, pv models.PackageVulns) []Match {
	if len(pv.Vulnerabilities) == 0 {
		return nil
	}

	// Index the full records by ID so that each group can pull in the
	// "upstream" identifiers and a summary.
	type rec struct {
		upstream []string
		aliases  []string
		summary  string
	}
	byID := make(map[string]rec, len(pv.Vulnerabilities))
	for _, v := range pv.Vulnerabilities {
		if v == nil {
			continue
		}
		byID[v.GetId()] = rec{
			upstream: v.GetUpstream(),
			aliases:  v.GetAliases(),
			summary:  v.GetSummary(),
		}
	}

	grouped := map[string]struct{}{}
	var out []Match
	add := func(ids []string, summary, severity string) {
		norm := make([]string, 0, len(ids))
		for _, id := range ids {
			norm = append(norm, model.CanonicalID(id))
		}
		out = append(out, Match{
			Component: comp,
			IDs:       model.SortedUnique(norm),
			Summary:   summary,
			Severity:  severity,
		})
	}

	for _, g := range pv.Groups {
		ids := append([]string{}, g.IDs...)
		ids = append(ids, g.Aliases...)
		summary := ""
		for _, id := range g.IDs {
			grouped[id] = struct{}{}
			r := byID[id]
			ids = append(ids, r.upstream...)
			ids = append(ids, r.aliases...)
			if summary == "" {
				summary = r.summary
			}
		}
		add(ids, summary, g.MaxSeverity)
	}

	// Defensive: a record that belongs to no group still counts.
	for _, v := range pv.Vulnerabilities {
		if v == nil {
			continue
		}
		if _, ok := grouped[v.GetId()]; ok {
			continue
		}
		ids := append([]string{v.GetId()}, v.GetAliases()...)
		ids = append(ids, v.GetUpstream()...)
		add(ids, v.GetSummary(), "")
	}
	return out
}

func sortComponents(cs []model.Component) {
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].Name != cs[j].Name {
			return cs[i].Name < cs[j].Name
		}
		return cs[i].Version < cs[j].Version
	})
}

// NeedsRelease reports whether the ecosystem names a distribution whose
// packages the vulnerability database only matches together with a release
// ("Alpine:v3.19"), and the release is missing. A lookup then finds nothing,
// whatever the package, so the component must not count as checked.
//
// Checked against api.osv.dev on 2026-12-09: Debian, Ubuntu, AlmaLinux, Rocky
// Linux and Red Hat match across releases when none is given; Alpine does not.
func NeedsRelease(ecosystem string) bool {
	return ecosystem == "Alpine"
}

// osPackageTypes are the package URL types of operating-system packages.
var osPackageTypes = map[string]struct{}{
	purl.TypeDebian: {}, purl.TypeApk: {}, purl.TypeRPM: {}, purl.TypeAlpm: {},
	purl.TypeOpkg: {}, purl.TypePacman: {}, purl.TypePortage: {},
}

// installedName returns the name of the installed package for a package URL
// of an operating-system package, and "" for anything else.
func installedName(packageURL string) string {
	if packageURL == "" {
		return ""
	}
	p, err := purl.FromString(packageURL)
	if err != nil {
		return ""
	}
	if _, ok := osPackageTypes[p.Type]; !ok {
		return ""
	}
	return p.Name
}

func firstOr(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}
