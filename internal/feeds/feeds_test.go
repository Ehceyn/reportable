package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const kevSample = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "catalogVersion": "2026.12.08",
  "count": 2,
  "vulnerabilities": [
    {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
     "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
     "dateAdded": "2021-12-10", "shortDescription": "JNDI features do not protect against attacker-controlled endpoints.",
     "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2021-3156", "vendorProject": "Sudo", "product": "Sudo",
     "vulnerabilityName": "Sudo Heap-Based Buffer Overflow Vulnerability",
     "dateAdded": "2022-04-06", "shortDescription": "Heap-based buffer overflow.",
     "knownRansomwareCampaignUse": "Unknown"}
  ]
}`

func euvdItems() []euvdItem {
	return []euvdItem{
		{ID: "EUVD-2021-34768", Description: "Log4Shell", Aliases: "GHSA-jfh8-c2jp-5v3q\nCVE-2021-44228\n", ExploitedSince: "Dec 10, 2021, 12:00:00 AM"},
		{ID: "EUVD-2026-0001", Description: "Only in the EUVD", Aliases: "CVE-2026-0001\n", ExploitedSince: "Nov 2, 2026, 12:00:00 AM"},
		{ID: "EUVD-2026-0002", Description: "No CVE yet", Aliases: "GHSA-aaaa-bbbb-cccc\n", ExploitedSince: ""},
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadFromFiles(t *testing.T) {
	l := &Loader{
		KEVFile:  writeFile(t, "kev.json", []byte(kevSample)),
		EUVDFile: writeFile(t, "euvd.json", mustJSON(t, euvdItems())),
	}
	ix, err := l.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if got := ix.Len(); got != 4 {
		t.Errorf("distinct exploited vulnerabilities = %d, want 4", got)
	}

	// Listed by both sources: one entry, filed under the CVE, with both
	// statements, reachable by every identifier.
	log4shell := ix.Lookup("CVE-2021-44228")
	if log4shell == nil {
		t.Fatal("CVE-2021-44228 not found")
	}
	if log4shell.ID != "CVE-2021-44228" {
		t.Errorf("canonical ID = %q, want the CVE", log4shell.ID)
	}
	if len(log4shell.Evidence) != 2 {
		t.Errorf("evidence = %+v, want one statement from each source", log4shell.Evidence)
	}
	if log4shell.Title != "Apache Log4j2 Remote Code Execution Vulnerability" {
		t.Errorf("title = %q", log4shell.Title)
	}
	for _, id := range []string{"cve-2021-44228", "GHSA-jfh8-c2jp-5v3q", "ghsa-JFH8-c2jp-5v3q", "EUVD-2021-34768"} {
		if ix.Lookup(id) != log4shell {
			t.Errorf("lookup by %q did not find the same entry", id)
		}
	}
	var kev, euvd Evidence
	for _, e := range log4shell.Evidence {
		switch e.Source {
		case SourceKEV:
			kev = e
		case SourceEUVD:
			euvd = e
		}
	}
	if kev.Since != "2021-12-10" || kev.Detail != "known use in ransomware campaigns" {
		t.Errorf("KEV evidence = %+v", kev)
	}
	if euvd.Since != "2021-12-10" || euvd.Ref != "EUVD-2021-34768" {
		t.Errorf("EUVD evidence = %+v", euvd)
	}

	// Ransomware use "Unknown" must not be reported as known.
	if sudo := ix.Lookup("CVE-2021-3156"); sudo == nil || sudo.Evidence[0].Detail != "" {
		t.Errorf("CVE-2021-3156 = %+v, want an entry with no ransomware note", sudo)
	}

	// Listed only by the EUVD, with a narrow no-break space in the date.
	if only := ix.Lookup("CVE-2026-0001"); only == nil || only.Evidence[0].Since != "2026-11-02" {
		t.Errorf("CVE-2026-0001 = %+v, want since 2026-11-02", only)
	}

	// No CVE: filed under the first identifier, found by either.
	noCVE := ix.Lookup("EUVD-2026-0002")
	if noCVE == nil || ix.Lookup("GHSA-aaaa-bbbb-cccc") != noCVE {
		t.Errorf("the entry without a CVE is not reachable by both of its identifiers")
	}

	if ix.Lookup("CVE-1999-0001") != nil {
		t.Error("a vulnerability on no list was reported as exploited")
	}

	if len(ix.Sources) != 2 || ix.Sources[0].Entries != 2 || ix.Sources[1].Entries != 3 {
		t.Errorf("sources = %+v", ix.Sources)
	}
	if ix.Sources[0].Version != "2026.12.08" || ix.Sources[0].Origin != "file" {
		t.Errorf("KEV status = %+v", ix.Sources[0])
	}
}

// Two different CVEs must never be merged into one entry, even when a source
// lists them together or they share another identifier.
func TestDistinctCVEsStayDistinct(t *testing.T) {
	kev := `{"vulnerabilities": [
		{"cveID": "CVE-2026-1111", "vulnerabilityName": "First", "dateAdded": "2026-01-01"},
		{"cveID": "CVE-2026-2222", "vulnerabilityName": "Second", "dateAdded": "2026-02-02"}]}`
	euvd := []euvdItem{
		{ID: "EUVD-2026-9", Aliases: "CVE-2026-1111\nCVE-2026-2222\nGHSA-xxxx-yyyy-zzzz\n", ExploitedSince: "Mar 3, 2026, 12:00:00 AM"},
	}
	l := &Loader{
		KEVFile:  writeFile(t, "kev.json", []byte(kev)),
		EUVDFile: writeFile(t, "euvd.json", mustJSON(t, euvd)),
	}
	ix, err := l.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	first, second := ix.Lookup("CVE-2026-1111"), ix.Lookup("CVE-2026-2222")
	if first == nil || second == nil {
		t.Fatal("an entry is missing")
	}
	if first == second {
		t.Fatal("two different CVEs were merged into one entry")
	}
	if first.ID != "CVE-2026-1111" || first.Title != "First" || second.ID != "CVE-2026-2222" || second.Title != "Second" {
		t.Errorf("entries are mixed up: %+v / %+v", first, second)
	}
	for _, e := range []*Exploited{first, second} {
		if len(e.Evidence) != 2 {
			t.Errorf("%s: evidence = %+v, want KEV and EUVD", e.ID, e.Evidence)
		}
		for _, alias := range e.Aliases {
			if strings.HasPrefix(alias, "CVE-") {
				t.Errorf("%s lists another CVE (%s) as an alias", e.ID, alias)
			}
		}
	}
}

// server serves a KEV catalogue and a paged EUVD list, and can be told to fail.
type server struct {
	*httptest.Server
	kevHits, euvdHits atomic.Int32
	failKEV, failEUVD atomic.Bool
	euvd              []euvdItem
}

func newServer(t *testing.T, euvd []euvdItem) *server {
	t.Helper()
	s := &server{euvd: euvd}
	mux := http.NewServeMux()
	mux.HandleFunc("/kev.json", func(w http.ResponseWriter, r *http.Request) {
		s.kevHits.Add(1)
		if s.failKEV.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, kevSample)
	})
	mux.HandleFunc("/api/search", func(w http.ResponseWriter, r *http.Request) {
		s.euvdHits.Add(1)
		if s.failEUVD.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		if r.URL.Query().Get("exploited") != "true" {
			http.Error(w, "the exploited filter is missing", http.StatusBadRequest)
			return
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("size"))
		start, end := page*size, page*size+size
		if start > len(s.euvd) {
			start = len(s.euvd)
		}
		if end > len(s.euvd) {
			end = len(s.euvd)
		}
		_ = json.NewEncoder(w).Encode(euvdPage{Items: s.euvd[start:end], Total: len(s.euvd)})
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func (s *server) loader(cacheDir string, now *time.Time) *Loader {
	return &Loader{
		HTTPClient: s.Client(),
		KEVURL:     s.URL + "/kev.json",
		EUVDURL:    s.URL + "/api/search",
		CacheDir:   cacheDir,
		MaxAge:     6 * time.Hour,
		Now:        func() time.Time { return *now },
		retryWait:  time.Millisecond,
	}
}

func TestLoadPagesThroughEUVD(t *testing.T) {
	// 250 entries: three pages of 100.
	var items []euvdItem
	for i := 0; i < 250; i++ {
		items = append(items, euvdItem{
			ID:             fmt.Sprintf("EUVD-2026-%d", 1000+i),
			Aliases:        fmt.Sprintf("CVE-2026-%d\n", 1000+i),
			ExploitedSince: "Jan 5, 2026, 12:00:00 AM",
		})
	}
	s := newServer(t, items)
	now := time.Now()
	ix, err := s.loader("", &now).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := s.euvdHits.Load(); got != 3 {
		t.Errorf("EUVD requests = %d, want 3 pages", got)
	}
	if ix.Sources[1].Entries != 250 {
		t.Errorf("EUVD entries = %d, want 250", ix.Sources[1].Entries)
	}
	for _, id := range []string{"CVE-2026-1000", "CVE-2026-1100", "CVE-2026-1249"} {
		if ix.Lookup(id) == nil {
			t.Errorf("%s from the EUVD is missing", id)
		}
	}
}

func TestCacheAndOutages(t *testing.T) {
	s := newServer(t, euvdItems())
	cache := t.TempDir()
	now := time.Now()
	ctx := context.Background()

	// First run: both downloaded and cached.
	ix, err := s.loader(cache, &now).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ix.Sources[0].Origin != "network" || ix.Sources[1].Origin != "network" {
		t.Errorf("first run origins = %q, %q; want network", ix.Sources[0].Origin, ix.Sources[1].Origin)
	}
	kevHits, euvdHits := s.kevHits.Load(), s.euvdHits.Load()

	// Second run within the hour: served from the cache, no requests.
	now = now.Add(time.Hour)
	ix, err = s.loader(cache, &now).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.kevHits.Load() != kevHits || s.euvdHits.Load() != euvdHits {
		t.Error("a fresh cache was not used: the sources were contacted again")
	}
	if ix.Sources[0].Origin != "cache" || ix.Sources[1].Origin != "cache" {
		t.Errorf("origins = %q, %q; want cache", ix.Sources[0].Origin, ix.Sources[1].Origin)
	}
	if ix.Lookup("CVE-2021-44228") == nil {
		t.Error("the cached copy lost an entry")
	}

	// A day later both sources are down: the old copies are used, and the
	// result says so.
	now = now.Add(24 * time.Hour)
	s.failKEV.Store(true)
	s.failEUVD.Store(true)
	ix, err = s.loader(cache, &now).Load(ctx)
	if err != nil {
		t.Fatalf("an outage with a cached copy must not fail the check: %v", err)
	}
	for _, src := range ix.Sources {
		if src.Origin != "stale cache" || src.Warning == "" {
			t.Errorf("%s: origin %q, warning %q; want a stale cache with a warning", src.Name, src.Origin, src.Warning)
		}
	}
	if ix.Lookup("CVE-2021-44228") == nil {
		t.Error("the stale copy lost an entry")
	}
}

// With no cache at all, the KEV catalogue is essential and the EUVD is not.
func TestOutageWithoutCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	now := time.Now()

	t.Run("EUVD down: the check goes on with KEV and says so", func(t *testing.T) {
		s := newServer(t, euvdItems())
		s.failEUVD.Store(true)
		ix, err := s.loader("", &now).Load(ctx)
		if err != nil {
			t.Fatalf("the EUVD being down must not fail the check: %v", err)
		}
		if ix.Lookup("CVE-2021-44228") == nil {
			t.Error("the KEV entries are missing")
		}
		euvd := ix.Sources[1]
		if euvd.Entries != 0 || euvd.Warning == "" {
			t.Errorf("EUVD status = %+v, want no entries and a warning", euvd)
		}
	})

	t.Run("KEV down: the check fails", func(t *testing.T) {
		s := newServer(t, euvdItems())
		s.failKEV.Store(true)
		if _, err := s.loader("", &now).Load(ctx); err == nil {
			t.Fatal("the check went ahead without the KEV catalogue")
		}
	})
}

// The KEV catalogue has a second location. It is asked only when the first
// fails, and the result says that it was used.
func TestKEVSecondLocation(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	// mirror serves the catalogue, or an error page when broken is set.
	var mirrorHits atomic.Int32
	var broken atomic.Bool
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHits.Add(1)
		if broken.Load() {
			fmt.Fprint(w, "<html>not the catalogue</html>")
			return
		}
		fmt.Fprint(w, kevSample)
	}))
	defer mirror.Close()

	withMirror := func(s *server, cacheDir string) *Loader {
		l := s.loader(cacheDir, &now)
		l.KEVMirrorURL = mirror.URL
		return l
	}

	t.Run("not asked while the first location works", func(t *testing.T) {
		s := newServer(t, euvdItems())
		ix, err := withMirror(s, "").Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := mirrorHits.Load(); got != 0 {
			t.Errorf("the second location was asked %d time(s) although the first worked", got)
		}
		if kev := ix.Sources[0]; kev.Warning != "" {
			t.Errorf("KEV warning = %q, want none", kev.Warning)
		}
	})

	t.Run("used when the first location fails, and the result says so", func(t *testing.T) {
		mirrorHits.Store(0)
		s := newServer(t, euvdItems())
		s.failKEV.Store(true)
		cache := t.TempDir()
		ix, err := withMirror(s, cache).Load(ctx)
		if err != nil {
			t.Fatalf("the check failed although the second location works: %v", err)
		}
		if mirrorHits.Load() != 1 {
			t.Errorf("second location asked %d time(s), want 1", mirrorHits.Load())
		}
		if ix.Lookup("CVE-2021-44228") == nil || ix.Lookup("CVE-2021-3156") == nil {
			t.Error("entries of the catalogue are missing")
		}
		kev := ix.Sources[0]
		if kev.Origin != "network" || kev.Entries != 2 || kev.Version != "2026.12.08" {
			t.Errorf("KEV status = %+v", kev)
		}
		for _, want := range []string{mirror.URL, "the first download failed", "503"} {
			if !strings.Contains(kev.Warning, want) {
				t.Errorf("KEV warning = %q, want it to mention %q", kev.Warning, want)
			}
		}

		// The copy is cached like any other download.
		mirrorHits.Store(0)
		kevHits := s.kevHits.Load()
		ix, err = withMirror(s, cache).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if ix.Sources[0].Origin != "cache" || mirrorHits.Load() != 0 || s.kevHits.Load() != kevHits {
			t.Errorf("second run: origin %q, %d request(s) to the second location; want the cached copy and no requests",
				ix.Sources[0].Origin, mirrorHits.Load())
		}
	})

	t.Run("both fail: the check fails and names both", func(t *testing.T) {
		broken.Store(true)
		defer broken.Store(false)
		s := newServer(t, euvdItems())
		s.failKEV.Store(true)
		_, err := withMirror(s, "").Load(ctx)
		if err == nil {
			t.Fatal("the check went ahead without the KEV catalogue")
		}
		for _, want := range []string{"503", mirror.URL, "not valid JSON"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error = %q, want it to mention %q", err, want)
			}
		}
	})

	t.Run("a bad copy never replaces a good cached one", func(t *testing.T) {
		s := newServer(t, euvdItems())
		cache := t.TempDir()
		if _, err := withMirror(s, cache).Load(ctx); err != nil {
			t.Fatal(err)
		}
		broken.Store(true)
		defer broken.Store(false)
		s.failKEV.Store(true)
		later := now.Add(24 * time.Hour)
		l := withMirror(s, cache)
		l.Now = func() time.Time { return later }
		ix, err := l.Load(ctx)
		if err != nil {
			t.Fatalf("an outage with a cached copy must not fail the check: %v", err)
		}
		if ix.Sources[0].Origin != "stale cache" || ix.Lookup("CVE-2021-44228") == nil {
			t.Errorf("KEV status = %+v, want the older cached copy", ix.Sources[0])
		}
	})

	t.Run("a custom first location has no second unless one is given", func(t *testing.T) {
		l := &Loader{KEVURL: "https://example.invalid/kev.json"}
		first, second := l.kevLocations()
		if first != "https://example.invalid/kev.json" || second != "" {
			t.Errorf("locations = %q, %q; want the custom one and no second", first, second)
		}
		first, second = (&Loader{}).kevLocations()
		if first != DefaultKEVURL || second != DefaultKEVMirrorURL {
			t.Errorf("default locations = %q, %q", first, second)
		}
	})
}

// An error page or an empty document must never be accepted, and must never
// replace a good cached copy.
func TestBadDownloadDoesNotReplaceCache(t *testing.T) {
	cache := t.TempDir()
	now := time.Now()
	good := newServer(t, euvdItems())
	if _, err := good.loader(cache, &now).Load(context.Background()); err != nil {
		t.Fatal(err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"vulnerabilities": [], "items": [], "total": 0}`)
	}))
	defer bad.Close()

	now = now.Add(24 * time.Hour)
	l := &Loader{HTTPClient: bad.Client(), KEVURL: bad.URL, EUVDURL: bad.URL, CacheDir: cache, MaxAge: time.Hour, Now: func() time.Time { return now }, retryWait: time.Millisecond}
	ix, err := l.Load(context.Background())
	if err != nil {
		t.Fatalf("an empty download with a good cached copy must not fail: %v", err)
	}
	if ix.Lookup("CVE-2021-44228") == nil || ix.Lookup("CVE-2026-0001") == nil {
		t.Error("an empty download replaced the good cached copy")
	}
	if ix.Sources[0].Origin != "stale cache" {
		t.Errorf("KEV origin = %q, want stale cache", ix.Sources[0].Origin)
	}
}

func TestSkipEUVD(t *testing.T) {
	l := &Loader{KEVFile: writeFile(t, "kev.json", []byte(kevSample)), SkipEUVD: true}
	ix, err := l.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ix.Len() != 2 || ix.Sources[1].Warning == "" {
		t.Errorf("entries = %d, EUVD status = %+v", ix.Len(), ix.Sources[1])
	}
}

// A file the user named must be usable. Unlike a download that fails, it is
// never skipped with a warning.
func TestRejectsUnusableEUVDFile(t *testing.T) {
	kev := writeFile(t, "kev.json", []byte(kevSample))
	for name, path := range map[string]string{
		"missing":    filepath.Join(t.TempDir(), "no-such-file.json"),
		"not JSON":   writeFile(t, "euvd.json", []byte("<html>error</html>")),
		"empty list": writeFile(t, "euvd.json", []byte("[]")),
	} {
		l := &Loader{KEVFile: kev, EUVDFile: path}
		if _, err := l.Load(context.Background()); err == nil {
			t.Errorf("an EUVD file that is %s was accepted", name)
		}
	}
}

func TestRejectsUnusableFiles(t *testing.T) {
	for name, content := range map[string]string{
		"not JSON":      "<html>error</html>",
		"empty list":    `{"vulnerabilities": []}`,
		"wrong content": `{"something": "else"}`,
	} {
		l := &Loader{KEVFile: writeFile(t, "kev.json", []byte(content)), SkipEUVD: true}
		if _, err := l.Load(context.Background()); err == nil {
			t.Errorf("a KEV file that is %s was accepted", name)
		}
	}
}

func TestEUVDDate(t *testing.T) {
	for in, want := range map[string]string{
		"Dec 7, 2026, 12:00:00 AM": "2026-12-07",
		"Oct 26, 2026, 6:51:33 PM": "2026-10-26",
		"Jan 1, 2026, 1:02:03 PM":  "2026-01-01",
		"2026-03-04T10:00:00Z":     "2026-03-04",
		"":                         "",
		"some day":                 "some day", // kept, not dropped
	} {
		if got := euvdDate(in); got != want {
			t.Errorf("euvdDate(%q) = %q, want %q", in, got, want)
		}
	}
}
