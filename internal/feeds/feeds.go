// Package feeds loads the public lists of vulnerabilities that are known to
// be exploited: the CISA Known Exploited Vulnerabilities catalogue (KEV) and
// the exploited entries of the ENISA European Vulnerability Database (EUVD).
package feeds

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ehceyn/reportable/internal/model"
)

// Names of the sources, as shown to the user.
const (
	SourceKEV  = "CISA KEV"
	SourceEUVD = "ENISA EUVD"
)

// Default locations of the feeds.
const (
	DefaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// DefaultKEVMirrorURL is CISA's own copy of the catalogue on GitHub
	// (github.com/cisagov/kev-data). It is asked when cisa.gov cannot be
	// reached, which happens from some hosted build machines.
	DefaultKEVMirrorURL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
	DefaultEUVDURL      = "https://euvdservices.enisa.europa.eu/api/search"
)

// Evidence is one public statement that a vulnerability has been exploited.
type Evidence struct {
	// Source is SourceKEV or SourceEUVD.
	Source string `json:"source" yaml:"source"`
	// Ref is the entry's identifier in that source (a CVE or EUVD ID).
	Ref string `json:"ref" yaml:"ref"`
	// Since is the date the source lists exploitation from, as YYYY-MM-DD.
	Since string `json:"since,omitempty" yaml:"since,omitempty"`
	// Detail is extra context, such as known use in ransomware campaigns.
	Detail string `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// Exploited is a vulnerability that at least one source lists as exploited.
type Exploited struct {
	// ID is the canonical identifier: the CVE where one exists.
	ID string
	// Aliases are the other identifiers of the same vulnerability.
	Aliases     []string
	Title       string
	Description string
	Evidence    []Evidence
}

// SourceStatus says how loading one source went.
type SourceStatus struct {
	Name    string `json:"name"`
	Entries int    `json:"entries"`
	// Version is the source's own release marker, when it has one.
	Version string `json:"version,omitempty"`
	// Origin is "network", "cache", "stale cache" or "file".
	Origin string `json:"origin"`
	// Warning is set when the source could not be refreshed or was skipped.
	Warning string `json:"warning,omitempty"`
}

// Index answers "is this vulnerability known to be exploited?".
type Index struct {
	byID    map[string]*Exploited
	Sources []SourceStatus
}

// Lookup returns the exploited vulnerability with the given identifier, which
// may be any of its aliases, or nil.
func (ix *Index) Lookup(id string) *Exploited {
	if ix == nil {
		return nil
	}
	return ix.byID[model.NormaliseID(id)]
}

// Len returns the number of distinct exploited vulnerabilities.
func (ix *Index) Len() int {
	seen := map[*Exploited]struct{}{}
	for _, e := range ix.byID {
		seen[e] = struct{}{}
	}
	return len(seen)
}

// add records one source's statement about one vulnerability.
//
// ids are all identifiers the source gives for it. Two rules keep distinct
// vulnerabilities apart: a CVE is never treated as an alias of another CVE,
// and an identifier that already belongs to one entry is never moved to
// another.
func (ix *Index) add(ids []string, title, description string, ev Evidence) {
	var norm []string
	seen := map[string]struct{}{}
	for _, id := range ids {
		id = model.NormaliseID(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		norm = append(norm, id)
	}
	if len(norm) == 0 {
		return
	}

	canon := canonical(norm)
	entry := ix.byID[canon]
	if entry == nil && !model.IsCVE(canon) {
		// No CVE to anchor on: attach to an entry that shares an identifier.
		for _, id := range norm {
			if e := ix.byID[id]; e != nil {
				entry = e
				break
			}
		}
	}
	if entry == nil {
		entry = &Exploited{ID: canon}
		ix.byID[canon] = entry
	}

	for _, id := range norm {
		if id == entry.ID || model.IsCVE(id) {
			continue
		}
		if other, taken := ix.byID[id]; taken && other != entry {
			continue
		}
		ix.byID[id] = entry
		entry.Aliases = append(entry.Aliases, id)
	}
	entry.Aliases = model.SortedUnique(entry.Aliases)

	if entry.Title == "" {
		entry.Title = title
	}
	if entry.Description == "" {
		entry.Description = description
	}
	entry.Evidence = append(entry.Evidence, ev)
}

// canonical picks the identifier to show: the first CVE, else the first ID.
func canonical(ids []string) string {
	for _, id := range ids {
		if model.IsCVE(id) {
			return id
		}
	}
	return ids[0]
}

// Loader fetches the feeds, keeping a copy on disk so that a short outage of
// a source does not stop the check.
type Loader struct {
	HTTPClient *http.Client
	UserAgent  string
	// CacheDir is where downloaded feeds are kept. Empty disables caching.
	CacheDir string
	// MaxAge is how long a cached copy is used without contacting the source.
	MaxAge time.Duration
	// KEVURL and EUVDURL override the default feed locations.
	KEVURL  string
	EUVDURL string
	// KEVMirrorURL is a second location of the KEV catalogue, asked when the
	// first cannot be reached. When both are empty the defaults are used;
	// with KEVURL set and KEVMirrorURL empty there is no second location.
	KEVMirrorURL string
	// KEVFile and EUVDFile read a feed from a local file instead of the
	// network, for networks without internet access and for tests.
	KEVFile  string
	EUVDFile string
	// SkipEUVD leaves the EUVD out.
	SkipEUVD bool
	Logger   *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	// retryWait is the pause before the second attempt at a request; the
	// pause before the third is twice as long. Zero means two seconds.
	retryWait time.Duration
}

// Load builds the index. KEV is required: if it cannot be loaded at all, Load
// fails. EUVD is a second source: if it cannot be downloaded, the index is
// built from KEV alone and the failure is recorded in Sources. An EUVD file
// given explicitly is required too.
func (l *Loader) Load(ctx context.Context) (*Index, error) {
	ix := &Index{byID: map[string]*Exploited{}}

	kevData, kevStatus, err := l.fetch(ctx, SourceKEV, "kev.json", l.KEVFile, l.fetchKEV)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", SourceKEV, err)
	}
	if err := parseKEV(kevData, ix, &kevStatus); err != nil {
		return nil, fmt.Errorf("%s: %w", SourceKEV, err)
	}
	ix.Sources = append(ix.Sources, kevStatus)

	if l.SkipEUVD {
		ix.Sources = append(ix.Sources, SourceStatus{Name: SourceEUVD, Origin: "skipped", Warning: "not consulted (skipped on request)"})
		return ix, nil
	}

	euvdStatus := SourceStatus{Name: SourceEUVD}
	euvdData, st, err := l.fetch(ctx, SourceEUVD, "euvd.json", l.EUVDFile, func(ctx context.Context) ([]byte, string, error) {
		data, err := l.fetchEUVD(ctx)
		return data, "", err
	})
	if err == nil {
		euvdStatus = st
		err = parseEUVD(euvdData, ix, &euvdStatus)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// A file the user named must be usable: carrying on without it would
		// quietly check against less than they asked for.
		if l.EUVDFile != "" {
			return nil, fmt.Errorf("%s: %w", SourceEUVD, err)
		}
		euvdStatus.Origin = "unavailable"
		euvdStatus.Entries = 0
		euvdStatus.Warning = "could not be loaded, so it was not consulted: " + err.Error()
	}
	ix.Sources = append(ix.Sources, euvdStatus)
	return ix, nil
}

// fetch returns the raw feed, from a local file, a fresh cache, the network,
// or (if the network fails) a stale cache, in that order of preference.
//
// download returns the feed and, when there is something the reader of the
// report should know about how it was obtained, a note that completes the
// sentence "<source name> ...".
func (l *Loader) fetch(ctx context.Context, name, cacheName, file string, download func(context.Context) (data []byte, note string, err error)) ([]byte, SourceStatus, error) {
	status := SourceStatus{Name: name}

	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, status, err
		}
		status.Origin = "file"
		return data, status, nil
	}

	cachePath := ""
	if l.CacheDir != "" {
		cachePath = filepath.Join(l.CacheDir, cacheName)
	}

	var cached []byte
	var cachedAt time.Time
	if cachePath != "" {
		if st, err := os.Stat(cachePath); err == nil {
			if data, err := os.ReadFile(cachePath); err == nil && len(data) > 0 {
				cached, cachedAt = data, st.ModTime()
			}
		}
	}
	if cached != nil && l.MaxAge > 0 && l.now().Sub(cachedAt) < l.MaxAge {
		status.Origin = "cache"
		return cached, status, nil
	}

	data, note, err := download(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, status, ctx.Err()
		}
		if cached != nil {
			status.Origin = "stale cache"
			status.Warning = fmt.Sprintf("could not be refreshed (%v); using the copy downloaded on %s",
				err, cachedAt.UTC().Format("2006-01-02 15:04 UTC"))
			return cached, status, nil
		}
		return nil, status, err
	}

	status.Origin = "network"
	status.Warning = note
	if cachePath != "" {
		if werr := writeFileAtomic(cachePath, data); werr != nil {
			l.logger().Warn("could not cache feed", "feed", name, "error", werr)
		}
	}
	return data, status, nil
}

func (l *Loader) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Loader) logger() *slog.Logger {
	if l.Logger != nil {
		return l.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (l *Loader) client() *http.Client {
	if l.HTTPClient != nil {
		return l.HTTPClient
	}
	return http.DefaultClient
}

// maxFeedBytes bounds how much is read from a feed endpoint.
const maxFeedBytes = 256 << 20

// get performs one GET with a few retries on transient failures.
func (l *Loader) get(ctx context.Context, url string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * l.retryPause()):
			}
		}
		data, retry, err := l.getOnce(ctx, url)
		if err == nil {
			return data, nil
		}
		lastErr = err
		if !retry {
			break
		}
	}
	return nil, lastErr
}

func (l *Loader) retryPause() time.Duration {
	if l.retryWait > 0 {
		return l.retryWait
	}
	return 2 * time.Second
}

func (l *Loader) getOnce(ctx context.Context, url string) (data []byte, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/json")
	if l.UserAgent != "" {
		req.Header.Set("User-Agent", l.UserAgent)
	}
	resp, err := l.client().Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		transient := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, transient, fmt.Errorf("GET %s: unexpected status %s", url, resp.Status)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil {
		return nil, true, err
	}
	if len(data) > maxFeedBytes {
		return nil, false, errors.New("response is unexpectedly large")
	}
	return data, false, nil
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmpName)
		return errors.Join(werr, cerr)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// SortEvidence orders evidence by source name, then by date.
func SortEvidence(ev []Evidence) {
	sort.SliceStable(ev, func(i, j int) bool {
		if ev[i].Source != ev[j].Source {
			return ev[i].Source < ev[j].Source
		}
		return ev[i].Since < ev[j].Since
	})
}

// DedupeEvidence removes repeated statements from the same source entry.
func DedupeEvidence(ev []Evidence) []Evidence {
	seen := map[string]struct{}{}
	out := make([]Evidence, 0, len(ev))
	for _, e := range ev {
		key := e.Source + "|" + strings.ToUpper(e.Ref)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, e)
	}
	SortEvidence(out)
	return out
}
