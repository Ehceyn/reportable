package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ehceyn/reportable/internal/model"
)

// euvdPage is one page of the EUVD search API.
type euvdPage struct {
	Items []euvdItem `json:"items"`
	Total int        `json:"total"`
}

type euvdItem struct {
	ID             string `json:"id"`
	Description    string `json:"description"`
	Aliases        string `json:"aliases"` // newline-separated
	ExploitedSince string `json:"exploitedSince"`
}

const (
	euvdPageSize = 100 // the API's maximum
	// euvdMaxPages is a safety stop. At 100 entries a page it allows for a
	// list more than ten times its size at the time of writing (about 1,900).
	euvdMaxPages    = 250
	euvdConcurrency = 4
)

// fetchEUVD downloads every exploited entry and returns them as one JSON array.
func (l *Loader) fetchEUVD(ctx context.Context) ([]byte, error) {
	base := l.EUVDURL
	if base == "" {
		base = DefaultEUVDURL
	}

	first, err := l.euvdPage(ctx, base, 0)
	if err != nil {
		return nil, err
	}
	if first.Total <= 0 || len(first.Items) == 0 {
		return nil, errors.New("the response contains no exploited vulnerabilities")
	}
	pages := (first.Total + euvdPageSize - 1) / euvdPageSize
	if pages > euvdMaxPages {
		return nil, fmt.Errorf("the list has %d entries, far more than expected; refusing to download it", first.Total)
	}

	results := make([][]euvdItem, pages)
	results[0] = first.Items

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		sem      = make(chan struct{}, euvdConcurrency)
	)
	for p := 1; p < pages; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			page, err := l.euvdPage(ctx, base, p)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				return
			}
			results[p] = page.Items
		}(p)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}

	var all []euvdItem
	seen := map[string]struct{}{}
	for _, items := range results {
		for _, it := range items {
			if it.ID == "" {
				continue
			}
			if _, dup := seen[it.ID]; dup {
				continue
			}
			seen[it.ID] = struct{}{}
			all = append(all, it)
		}
	}
	// The list can change while it is being paged through. Accept a small
	// difference, but reject a download that is clearly incomplete.
	if len(all) < first.Total*9/10 {
		return nil, fmt.Errorf("download incomplete: got %d of %d entries", len(all), first.Total)
	}
	return json.Marshal(all)
}

func (l *Loader) euvdPage(ctx context.Context, base string, page int) (*euvdPage, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("exploited", "true")
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(euvdPageSize))
	u.RawQuery = q.Encode()

	data, err := l.get(ctx, u.String())
	if err != nil {
		return nil, err
	}
	var out euvdPage
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("page %d is not valid JSON", page)
	}
	return &out, nil
}

func parseEUVD(data []byte, ix *Index, status *SourceStatus) error {
	var items []euvdItem
	if err := json.Unmarshal(data, &items); err != nil {
		return errors.New("not valid JSON: " + err.Error())
	}
	if len(items) == 0 {
		return errors.New("the list contains no entries")
	}
	n := 0
	for _, it := range items {
		euvdID := strings.TrimSpace(it.ID)
		if euvdID == "" {
			continue
		}
		ev := Evidence{
			Source: SourceEUVD,
			Ref:    model.NormaliseID(euvdID),
			Since:  euvdDate(it.ExploitedSince),
		}
		description := strings.TrimSpace(it.Description)

		// The CVE, when there is one, is the identifier other tools use, so
		// file the entry under it. An entry that names several CVEs is
		// recorded once under each, so that none of them is missed.
		var cves []string
		others := []string{}
		for _, alias := range splitLines(it.Aliases) {
			if model.IsCVE(model.NormaliseID(alias)) {
				cves = append(cves, alias)
			} else {
				others = append(others, alias)
			}
		}
		others = append(others, euvdID)
		if len(cves) == 0 {
			ix.add(others, "", description, ev)
		}
		for _, cve := range cves {
			ix.add(append([]string{cve}, others...), "", description, ev)
		}
		n++
	}
	status.Entries = n
	return nil
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// euvdDate converts the EUVD's "Dec 7, 2026, 12:00:00 AM" into "2026-12-07".
// An unparseable value is returned unchanged rather than dropped.
func euvdDate(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Some Java date formatters put a narrow no-break space before AM/PM.
	clean := strings.NewReplacer(" ", " ", " ", " ").Replace(s)
	for _, layout := range []string{"Jan 2, 2006, 3:04:05 PM", "Jan 2, 2006 3:04:05 PM", time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, clean); err == nil {
			return t.Format("2006-01-02")
		}
	}
	return s
}
