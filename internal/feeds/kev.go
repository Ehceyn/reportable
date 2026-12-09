package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// kevCatalog is the shape of the CISA KEV JSON feed.
type kevCatalog struct {
	CatalogVersion  string     `json:"catalogVersion"`
	Count           int        `json:"count"`
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID             string `json:"cveID"`
	VendorProject     string `json:"vendorProject"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerabilityName"`
	DateAdded         string `json:"dateAdded"`
	ShortDescription  string `json:"shortDescription"`
	KnownRansomware   string `json:"knownRansomwareCampaignUse"`
}

// fetchKEV downloads the catalogue from its first location and, if that
// fails, from the second. The returned note says so when the second was used.
func (l *Loader) fetchKEV(ctx context.Context) (data []byte, note string, err error) {
	first, second := l.kevLocations()
	data, err = l.getKEV(ctx, first)
	if err == nil {
		return data, "", nil
	}
	if second == "" || ctx.Err() != nil {
		return nil, "", err
	}
	l.logger().Warn("could not download the KEV catalogue; trying its second location", "error", err, "second", second)
	data, secondErr := l.getKEV(ctx, second)
	if secondErr != nil {
		return nil, "", fmt.Errorf("%w; the copy at %s could not be used either: %v", err, second, secondErr)
	}
	return data, fmt.Sprintf("was downloaded from the copy at %s, because the first download failed (%v)", second, err), nil
}

// kevLocations returns where the catalogue is downloaded from, and where
// from if that fails ("" for nowhere).
func (l *Loader) kevLocations() (first, second string) {
	first, second = l.KEVURL, l.KEVMirrorURL
	if first == "" {
		first = DefaultKEVURL
		if second == "" {
			second = DefaultKEVMirrorURL
		}
	}
	return first, second
}

// getKEV downloads the catalogue from one location and checks that it is the
// catalogue.
func (l *Loader) getKEV(ctx context.Context, url string) ([]byte, error) {
	data, err := l.get(ctx, url)
	if err != nil {
		return nil, err
	}
	// Refuse to cache something that is not the catalogue (an error page,
	// for example), so a bad download can never replace a good copy.
	var probe kevCatalog
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, errors.New("the response is not valid JSON")
	}
	if len(probe.Vulnerabilities) == 0 {
		return nil, errors.New("the response contains no vulnerabilities")
	}
	return data, nil
}

func parseKEV(data []byte, ix *Index, status *SourceStatus) error {
	var cat kevCatalog
	if err := json.Unmarshal(data, &cat); err != nil {
		return errors.New("not valid JSON: " + err.Error())
	}
	if len(cat.Vulnerabilities) == 0 {
		return errors.New("the catalogue contains no vulnerabilities")
	}
	n := 0
	for _, v := range cat.Vulnerabilities {
		id := strings.TrimSpace(v.CVEID)
		if id == "" {
			continue
		}
		detail := ""
		if strings.EqualFold(strings.TrimSpace(v.KnownRansomware), "Known") {
			detail = "known use in ransomware campaigns"
		}
		ix.add([]string{id}, strings.TrimSpace(v.VulnerabilityName), strings.TrimSpace(v.ShortDescription), Evidence{
			Source: SourceKEV,
			Ref:    strings.ToUpper(id),
			Since:  strings.TrimSpace(v.DateAdded),
			Detail: detail,
		})
		n++
	}
	status.Entries = n
	status.Version = cat.CatalogVersion
	return nil
}
