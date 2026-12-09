package cli

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ehceyn/reportable/internal/cases"
	"github.com/Ehceyn/reportable/internal/config"
	"github.com/Ehceyn/reportable/internal/deadlines"
	"github.com/Ehceyn/reportable/internal/draft"
	"github.com/Ehceyn/reportable/internal/feeds"
	"github.com/Ehceyn/reportable/internal/findings"
	"github.com/Ehceyn/reportable/internal/model"
	"github.com/Ehceyn/reportable/internal/report"
	"github.com/Ehceyn/reportable/internal/sbom"
	"github.com/Ehceyn/reportable/internal/scan"
	"github.com/Ehceyn/reportable/internal/verdict"
	"github.com/Ehceyn/reportable/internal/version"
)

type checkOptions struct {
	sbomPath       string
	dir            string
	image          string
	imageArchive   string
	sbomOut        string
	product        string
	productVersion string
	format         string
	output         string
	failOn         string
	kevFile        string
	euvdFile       string
	noEUVD         bool
	noCache        bool
}

// feedMaxAge is how long a downloaded feed is reused. The lists change a few
// times a day at most, and the check is meant to run daily.
const feedMaxAge = 6 * time.Hour

func (a *app) checkCmd() *cobra.Command {
	var o checkOptions
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check a product for exploited vulnerabilities and say whether a report is due",
		Long: `Check reads the components of a product, from an SBOM, a source directory or a
container image, and compares them with the public lists of exploited
vulnerabilities (CISA KEV and ENISA EUVD).

It answers one question: is a report under Article 14 of the Cyber Resilience
Act due? The answer is yes, no, or "needs a human decision", each with its
reason. Every flagged vulnerability is recorded in the case file, with the
time it was first seen.

With no target, the current directory is scanned.

Exit codes: 0 nothing to do, 2 a decision is needed, 3 a report is due and
not yet submitted, 1 the check itself failed. See --fail-on.`,
		Example: `  reportable check --sbom sbom.cdx.json
  reportable check --dir . --sbom-out sbom.cdx.json
  reportable check --image-archive image.tar --product "Acme Gateway" --product-version 2.4.1`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.check(cmd, o) },
	}
	f := cmd.Flags()
	f.StringVar(&o.sbomPath, "sbom", "", "SBOM file to check (CycloneDX JSON or XML; SPDX 2.x JSON, tag-value, YAML or RDF)")
	f.StringVar(&o.dir, "dir", "", "source directory to scan for lockfiles and manifests")
	f.StringVar(&o.image, "image", "", "container image to scan (needs the docker command)")
	f.StringVar(&o.imageArchive, "image-archive", "", "container image saved as a tar file (docker save) to scan")
	f.StringVar(&o.sbomOut, "sbom-out", "", "when scanning a directory or image, also write the components found as a CycloneDX SBOM to this file")
	f.StringVar(&o.product, "product", "", "product name (default: from the settings file or the SBOM)")
	f.StringVar(&o.productVersion, "product-version", "", "product version (default: from the settings file or the SBOM)")
	f.StringVar(&o.format, "format", "text", "output format: text, markdown or json")
	f.StringVarP(&o.output, "output", "o", "", "write the report to this file instead of standard output")
	f.StringVar(&o.failOn, "fail-on", "decision", "when to exit non-zero: decision (a decision is needed or a report is due), reportable (only when a report is due), never")
	f.StringVar(&o.kevFile, "kev-file", "", "read the CISA KEV catalogue from this file instead of downloading it")
	f.StringVar(&o.euvdFile, "euvd-file", "", "read the EUVD exploited list from this file instead of downloading it")
	f.BoolVar(&o.noEUVD, "no-euvd", false, "do not consult the ENISA EUVD")
	f.BoolVar(&o.noCache, "no-cache", false, "always download the lists, ignoring copies kept from an earlier run")
	return cmd
}

func (o *checkOptions) validate() error {
	targets := 0
	for _, t := range []string{o.sbomPath, o.dir, o.image, o.imageArchive} {
		if t != "" {
			targets++
		}
	}
	if targets > 1 {
		return errUsage("give only one of --sbom, --dir, --image and --image-archive")
	}
	if targets == 0 {
		o.dir = "."
	}
	if o.sbomOut != "" && o.sbomPath != "" {
		return errUsage("--sbom-out writes an SBOM for a scanned directory or image; with --sbom you already have one")
	}
	switch o.format {
	case "text", "markdown", "json":
	default:
		return errUsage("--format must be text, markdown or json, not %q", o.format)
	}
	switch o.failOn {
	case "decision", "reportable", "never":
	default:
		return errUsage("--fail-on must be decision, reportable or never, not %q", o.failOn)
	}
	return nil
}

func (a *app) check(cmd *cobra.Command, o checkOptions) error {
	if err := o.validate(); err != nil {
		return err
	}
	ctx := cmd.Context()
	now := a.now()

	file, cfg, rules, err := a.load()
	if err != nil {
		return err
	}

	// --- What is inside the product?
	scanOpts := scan.Options{
		HTTPClient: a.env.HTTPClient,
		UserAgent:  version.UserAgent(),
		Logger:     a.logger(),
	}
	var (
		target     string
		info       *sbom.Info
		sbomTemp   string
		sbomTarget string
	)
	switch {
	case o.sbomPath != "":
		info, err = sbom.Inspect(o.sbomPath)
		if err != nil {
			return err
		}
		tmp, cleanup, perr := info.Prepare()
		if perr != nil {
			return perr
		}
		defer cleanup()
		scanOpts.SBOMPath = tmp
		sbomTemp = filepath.ToSlash(tmp)
		sbomTarget = filepath.ToSlash(o.sbomPath)
		target = fmt.Sprintf("%s (%s)", sbomTarget, info.Format)
	case o.dir != "":
		st, serr := os.Stat(o.dir)
		if serr != nil {
			return serr
		}
		if !st.IsDir() {
			return errUsage("%s is not a directory; to check an SBOM file use --sbom", o.dir)
		}
		scanOpts.Dir = o.dir
		target = "directory " + filepath.ToSlash(o.dir)
	case o.image != "":
		scanOpts.Image = o.image
		target = "container image " + o.image
	default:
		if _, serr := os.Stat(o.imageArchive); serr != nil {
			return serr
		}
		scanOpts.ImageArchive = o.imageArchive
		target = "container image archive " + filepath.ToSlash(o.imageArchive)
	}

	// --- Which vulnerabilities are being exploited?
	// Loaded first: without this list there is nothing to compare against,
	// and it is the quicker of the two steps to fail.
	a.progress("Loading the lists of exploited vulnerabilities...")
	loader := &feeds.Loader{
		HTTPClient: a.feedClient(),
		UserAgent:  version.UserAgent(),
		CacheDir:   a.cacheDir(),
		MaxAge:     feedMaxAge,
		KEVFile:    o.kevFile,
		EUVDFile:   o.euvdFile,
		SkipEUVD:   o.noEUVD,
		Logger:     a.logger(),
		Now:        a.env.Now,
	}
	if o.noCache {
		loader.MaxAge = 0
	}
	index, err := loader.Load(ctx)
	if err != nil {
		return fmt.Errorf("cannot load the list of exploited vulnerabilities: %w", err)
	}

	a.progress("Finding components and their known vulnerabilities...")
	res, err := scan.Run(ctx, scanOpts)
	switch {
	case errors.Is(err, scan.ErrNoComponents):
		if info != nil && info.Total > 0 {
			// The SBOM lists components, but none can be identified.
			res = &scan.Result{}
		} else {
			return fmt.Errorf("no components were found in %s, so there is nothing to check", target)
		}
	case err != nil:
		return err
	}
	if sbomTemp != "" {
		relabel(res, sbomTemp, sbomTarget)
	}

	// --- Product name and version: flag, then settings, then the SBOM.
	productName := firstNonEmpty(o.product, cfg.Product)
	productVersion := firstNonEmpty(o.productVersion, cfg.ProductVersion)
	if info != nil {
		productName = firstNonEmpty(productName, info.ProductName)
		productVersion = firstNonEmpty(productVersion, info.ProductVersion)
	}
	productName = firstNonEmpty(productName, file.Product)

	if o.sbomOut != "" {
		var buf bytes.Buffer
		if err := sbom.WriteCycloneDX(&buf, productName, productVersion, version.Version, res.Components, now); err != nil {
			return fmt.Errorf("write SBOM: %w", err)
		}
		if err := os.WriteFile(o.sbomOut, buf.Bytes(), 0o644); err != nil {
			return fmt.Errorf("write SBOM: %w", err)
		}
		a.progress("Wrote %s", o.sbomOut)
	}

	// --- Join the two, and record the result.
	found := findings.Correlate(res.Matches, index)
	added := file.Apply(found, productVersion, now)
	if productName != "" {
		file.Product = productName
	}
	evals := file.EvaluateAll(rules, now)

	// The case file is only created once there is something to record.
	if len(file.Cases) > 0 {
		if err := file.Save(a.casePath()); err != nil {
			return fmt.Errorf("save the case file: %w", err)
		}
	}

	if err := a.writeDrafts(evals, cfg, file.Product, now); err != nil {
		return err
	}

	rep := &report.Report{
		ToolVersion:    version.Version,
		GeneratedAt:    now,
		Target:         target,
		ProductName:    productName,
		ProductVersion: productVersion,
		Checked:        len(res.Components) - len(res.Unchecked),
		Unchecked:      unchecked(info, res),
		Notes:          notes(info),
		Sources:        index.Sources,
		Evaluations:    evals,
		StateDir:       filepath.ToSlash(a.stateDir),
		Scanned:        true,
	}
	for _, c := range added {
		rep.NewCaseIDs = append(rep.NewCaseIDs, c.ID)
	}

	if err := a.emit(rep, o.format, o.output); err != nil {
		return err
	}
	a.githubIntegration(rep)

	switch rep.Overall() {
	case report.OverallYes:
		if o.failOn != "never" {
			a.exit = ExitReportable
		}
	case report.OverallNeedsDecision:
		if o.failOn == "decision" {
			a.exit = ExitNeedsDecision
		}
	}
	return nil
}

// writeDrafts prepares the notification drafts for every reportable case
// that still has something to submit. Existing drafts are left alone.
func (a *app) writeDrafts(evals []cases.Evaluation, cfg config.Config, product string, now time.Time) error {
	for _, ev := range evals {
		if ev.Verdict.Answer != verdict.Reportable || !ev.Open() {
			continue
		}
		var stages []string
		for _, d := range ev.Deadlines {
			if d.State != deadlines.Submitted {
				stages = append(stages, d.Stage.ID)
			}
		}
		if _, err := draft.Write(a.stateDir, stages, ev, cfg, product, now, false); err != nil {
			return fmt.Errorf("write drafts for %s: %w", ev.Case.ID, err)
		}
	}
	return nil
}

// emit writes the report in the requested format to the requested place.
func (a *app) emit(rep *report.Report, format, output string) error {
	var buf bytes.Buffer
	switch format {
	case "json":
		if err := rep.JSON(&buf); err != nil {
			return err
		}
	case "markdown":
		rep.Markdown(&buf)
	default:
		rep.Text(&buf)
	}
	if output == "" {
		_, err := a.env.Stdout.Write(buf.Bytes())
		return err
	}
	if err := os.WriteFile(output, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}

// githubIntegration adds the report to the job summary and sets step outputs
// when running inside GitHub Actions. Failing to do so never fails the check.
func (a *app) githubIntegration(rep *report.Report) {
	if path := a.env.Getenv("GITHUB_STEP_SUMMARY"); path != "" {
		var buf bytes.Buffer
		rep.Markdown(&buf)
		buf.WriteString("\n")
		if err := appendFile(path, buf.Bytes()); err != nil {
			fmt.Fprintln(a.env.Stderr, "reportable: could not write the job summary:", err)
		}
	}
	if path := a.env.Getenv("GITHUB_OUTPUT"); path != "" {
		open := 0
		for _, ev := range rep.Evaluations {
			if ev.Open() {
				open++
			}
		}
		out := fmt.Sprintf("answer=%s\nopen-cases=%d\n", rep.Overall(), open)
		if err := appendFile(path, []byte(out)); err != nil {
			fmt.Fprintln(a.env.Stderr, "reportable: could not write the step outputs:", err)
		}
	}
}

func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	return errors.Join(werr, f.Close())
}

// feedClient is the HTTP client for the exploited-vulnerability lists.
func (a *app) feedClient() *http.Client {
	if a.env.HTTPClient != nil {
		return a.env.HTTPClient
	}
	return &http.Client{Timeout: 90 * time.Second}
}

// cacheDir is where downloaded lists are kept between runs.
func (a *app) cacheDir() string {
	if a.env.CacheDir != "" {
		return a.env.CacheDir
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "" // no cache; the lists are downloaded every time
	}
	return filepath.Join(base, "reportable")
}

// relabel replaces the temporary copy's path with the path the user gave.
func relabel(res *scan.Result, from, to string) {
	fix := func(c *model.Component) {
		c.Source = strings.Replace(filepath.ToSlash(c.Source), from, to, 1)
	}
	for i := range res.Components {
		fix(&res.Components[i])
	}
	for i := range res.Unchecked {
		fix(&res.Unchecked[i])
	}
	for i := range res.Matches {
		fix(&res.Matches[i].Component)
	}
}

// unchecked lists every component that was seen but could not be compared
// against vulnerability data, with the reason.
func unchecked(info *sbom.Info, res *scan.Result) []report.Unchecked {
	var out []report.Unchecked
	if info != nil {
		for _, s := range info.Skipped {
			out = append(out, report.Unchecked{Name: s.Component.Name, Version: s.Component.Version, Reason: s.Reason})
		}
	}
	for _, c := range res.Unchecked {
		reason := "it has no version"
		switch {
		case c.PURL == "":
			reason = "it has no package URL, so it cannot be looked up in the OSV database"
		case c.Ecosystem == "" && purlType(c.PURL) == "rpm":
			reason = "RPM packages cannot be matched from an SBOM yet; scan the image itself (--image-archive) to have them checked"
		case c.Ecosystem == "" && purlType(c.PURL) == "deb":
			reason = "its package URL names a distribution other than Debian or Ubuntu, which the OSV database does not cover"
		case c.Ecosystem == "":
			reason = fmt.Sprintf("its package type (%s) is not covered by the OSV database", purlType(c.PURL))
		case scan.NeedsRelease(c.Ecosystem):
			reason = fmt.Sprintf("its package URL does not say which %s release it belongs to (no usable \"distro\" qualifier), so it cannot be matched", c.Ecosystem)
		}
		out = append(out, report.Unchecked{Name: c.Name, Version: c.Version, Reason: reason})
	}
	return out
}

// notes lists what the reader must know to weigh the answer, beyond the
// components that could not be checked at all.
func notes(info *sbom.Info) []string {
	if info == nil || info.SourceUnknown == 0 {
		return nil
	}
	subject, verb := "operating-system packages were", "they were"
	if info.SourceUnknown == 1 {
		subject, verb = "operating-system package was", "it was"
	}
	return []string{fmt.Sprintf(
		"%d %s looked up by installed name, because the SBOM does not say which source package %s built from. "+
			"Debian, Ubuntu and Alpine record vulnerabilities under the source package, so one recorded under a different name is not found this way. "+
			"An SBOM made by a tool that records source packages, or a scan of the image itself (--image-archive), avoids this.",
		info.SourceUnknown, subject, verb)}
}

// purlType returns the type of a package URL: "maven" for "pkg:maven/...".
func purlType(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return "unknown"
	}
	if i := strings.IndexAny(rest, "/@?#"); i > 0 {
		return rest[:i]
	}
	return rest
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
