// Package config reads the optional project settings that pre-fill the
// notification drafts.
package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// FileName is the name of the settings file inside the state directory.
const FileName = "config.yaml"

// Config holds facts about the manufacturer and the product that the tool
// cannot work out by itself.
type Config struct {
	// Manufacturer is the legal name of the company that makes the product.
	Manufacturer string `yaml:"manufacturer"`
	// Product and ProductVersion override what the SBOM says.
	Product        string `yaml:"product"`
	ProductVersion string `yaml:"product_version"`
	// MemberStates lists, as two-letter codes, the EU Member States where the
	// product is made available.
	MemberStates []string `yaml:"member_states"`
}

// Template is written by "reportable init".
const Template = `# Reportable settings. Everything here is optional: it only pre-fills the
# notification drafts.

# Legal name of the company that makes the product.
manufacturer: ""

# Name and version of the product. Leave empty to take them from the SBOM.
product: ""
product_version: ""

# EU Member States where the product is made available, as two-letter codes,
# for example [DE, FR, NL].
member_states: []
`

// Load reads the settings. A missing file gives empty settings.
func Load(path string) (Config, error) {
	var c Config
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	// An empty file decodes to io.EOF, which simply means "no settings".
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	for i, ms := range c.MemberStates {
		c.MemberStates[i] = strings.ToUpper(strings.TrimSpace(ms))
	}
	return c, nil
}

// memberStateNames maps the codes of the 27 EU Member States to their names.
// Greece is listed twice: "GR" is its ISO code, "EL" the code the EU
// institutions use.
var memberStateNames = map[string]string{
	"EL": "Greece",
	"AT": "Austria", "BE": "Belgium", "BG": "Bulgaria", "HR": "Croatia",
	"CY": "Cyprus", "CZ": "Czechia", "DK": "Denmark", "EE": "Estonia",
	"FI": "Finland", "FR": "France", "DE": "Germany", "GR": "Greece",
	"HU": "Hungary", "IE": "Ireland", "IT": "Italy", "LV": "Latvia",
	"LT": "Lithuania", "LU": "Luxembourg", "MT": "Malta", "NL": "Netherlands",
	"PL": "Poland", "PT": "Portugal", "RO": "Romania", "SK": "Slovakia",
	"SI": "Slovenia", "ES": "Spain", "SE": "Sweden",
}

// MemberStateList renders the configured Member States by name. Codes that
// are not EU Member States are kept as written, so nothing is silently lost.
func (c Config) MemberStateList() string {
	names := make([]string, 0, len(c.MemberStates))
	for _, code := range c.MemberStates {
		if code == "" {
			continue
		}
		if name, ok := memberStateNames[code]; ok {
			names = append(names, name)
		} else {
			names = append(names, code)
		}
	}
	return strings.Join(names, ", ")
}
