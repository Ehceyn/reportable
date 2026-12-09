package config

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad(t *testing.T) {
	cfg, err := Load(write(t, `
manufacturer: Acme GmbH
product: Acme Gateway
product_version: "2.4.1"
member_states: [de, " fr", NL]
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Manufacturer != "Acme GmbH" || cfg.Product != "Acme Gateway" || cfg.ProductVersion != "2.4.1" {
		t.Errorf("config = %+v", cfg)
	}
	if got := cfg.MemberStateList(); got != "Germany, France, Netherlands" {
		t.Errorf("member states = %q", got)
	}
}

// Settings are optional: no file, an empty file and the untouched template
// all mean "nothing configured".
func TestLoadWithoutSettings(t *testing.T) {
	for name, path := range map[string]string{
		"missing file":       filepath.Join(t.TempDir(), FileName),
		"empty file":         write(t, ""),
		"only comments":      write(t, "# nothing yet\n"),
		"untouched template": write(t, Template),
	} {
		cfg, err := Load(path)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if cfg.Manufacturer != "" || cfg.Product != "" || cfg.ProductVersion != "" || cfg.MemberStateList() != "" {
			t.Errorf("%s: config = %+v, want it empty", name, cfg)
		}
	}
}

// A misspelt setting is reported, not silently ignored.
func TestLoadRejectsUnknownSettings(t *testing.T) {
	if _, err := Load(write(t, "manufacturer: Acme\nmember_state: [DE]\n")); err == nil {
		t.Error("a misspelt setting (member_state) was accepted")
	}
	if _, err := Load(write(t, "manufacturer: [not, a, name\n")); err == nil {
		t.Error("invalid YAML was accepted")
	}
}

func TestMemberStateList(t *testing.T) {
	c := Config{MemberStates: []string{"IE", "", "XX", "EL", "SE"}}
	// Codes that are not on the list are kept as written rather than dropped.
	// Greece is known by its ISO code (GR) and by the EU's own (EL).
	if got := c.MemberStateList(); got != "Ireland, XX, Greece, Sweden" {
		t.Errorf("member states = %q", got)
	}
	names := map[string]struct{}{}
	for _, name := range memberStateNames {
		names[name] = struct{}{}
	}
	if len(names) != 27 {
		t.Errorf("the list names %d Member States, want 27", len(names))
	}
}
