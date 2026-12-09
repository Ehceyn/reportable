package scan_test

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/Ehceyn/reportable/internal/sbom"
	"github.com/Ehceyn/reportable/internal/scan"
)

// TestParity checks that an SBOM of a container image leads to the same
// vulnerabilities as scanning the image itself. It is how the handling of
// operating-system packages in SBOMs (source package names, release names)
// was verified against real output of SBOM tools, and how to verify it again
// for a new tool or distribution.
//
// It needs the network and files that are too large to keep in the
// repository, so it only runs when asked to:
//
//	docker save debian:12 -o image.tar
//	syft scan docker-archive:image.tar -o cyclonedx-json=image.cdx.json
//	PARITY_IMAGE=image.tar PARITY_SBOMS=image.cdx.json go test ./internal/scan -run TestParity -v
//
// PARITY_SBOMS takes several files, separated by the path-list separator of
// the operating system (":" or, on Windows, ";").
func TestParity(t *testing.T) {
	image, sboms := os.Getenv("PARITY_IMAGE"), os.Getenv("PARITY_SBOMS")
	if image == "" || sboms == "" {
		t.Skip("set PARITY_IMAGE and PARITY_SBOMS to run this check")
	}
	ctx := context.Background()

	fromImage, err := scan.Run(ctx, scan.Options{ImageArchive: image})
	if err != nil {
		t.Fatal(err)
	}
	want := cvesByPackage(fromImage)
	t.Logf("image: %d components, %d with vulnerabilities", len(fromImage.Components), len(want))
	if len(want) == 0 {
		t.Fatal("the image has no known vulnerabilities, so it cannot show whether an SBOM finds them; use an older image")
	}

	for _, path := range strings.Split(sboms, string(os.PathListSeparator)) {
		info, err := sbom.Inspect(path)
		if err != nil {
			t.Fatal(err)
		}
		prepared, cleanup, err := info.Prepare()
		if err != nil {
			t.Fatal(err)
		}
		fromSBOM, err := scan.Run(ctx, scan.Options{SBOMPath: prepared})
		cleanup()
		if err != nil {
			t.Fatal(err)
		}
		got := cvesByPackage(fromSBOM)
		t.Logf("%s (%s): %d components, %d with vulnerabilities, %d skipped, %d with unknown source package",
			path, info.Format, len(fromSBOM.Components), len(got), len(info.Skipped), info.SourceUnknown)

		for pkg, cves := range want {
			if got[pkg] != cves {
				t.Errorf("%s: %s\n  image: %s\n  SBOM:  %s", path, pkg, cves, got[pkg])
			}
		}
		// A tool may list components the image scan does not, for example
		// software it recognised inside a binary. That is not a mismatch.
		for pkg := range got {
			if _, ok := want[pkg]; !ok {
				t.Logf("%s: only the SBOM lists %s", path, pkg)
			}
		}
	}
}

// cvesByPackage maps "name version" to the sorted CVEs matched for it.
func cvesByPackage(res *scan.Result) map[string]string {
	sets := map[string]map[string]struct{}{}
	for _, m := range res.Matches {
		key := m.Component.Label()
		for _, id := range m.IDs {
			if strings.HasPrefix(id, "CVE-") {
				if sets[key] == nil {
					sets[key] = map[string]struct{}{}
				}
				sets[key][id] = struct{}{}
			}
		}
	}
	out := map[string]string{}
	for key, set := range sets {
		ids := make([]string, 0, len(set))
		for id := range set {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out[key] = strings.Join(ids, " ")
	}
	return out
}
