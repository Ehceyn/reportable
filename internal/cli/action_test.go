package cli

// Tests that keep the GitHub Action (action.yml) and the release build
// (.goreleaser.yaml) in step with the program. Neither file is compiled, so
// without these a renamed flag or module would only show up in someone's
// workflow.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Ehceyn/reportable/internal/report"
)

const repoRoot = "../.."

// Set in the environment of a copy of this test program to make it stand in
// for the reportable program: it records its arguments and exits.
const (
	stubArgsFile = "REPORTABLE_TEST_STUB_ARGS"
	stubExitCode = "REPORTABLE_TEST_STUB_EXIT"
)

func TestMain(m *testing.M) {
	if path := os.Getenv(stubArgsFile); path != "" {
		if err := os.WriteFile(path, []byte(strings.Join(os.Args[1:], "\n")), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(99)
		}
		code, _ := strconv.Atoi(os.Getenv(stubExitCode))
		os.Exit(code)
	}
	os.Exit(m.Run())
}

type actionFile struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Inputs      map[string]struct {
		Default string `yaml:"default"`
	} `yaml:"inputs"`
	Outputs map[string]struct {
		Value string `yaml:"value"`
	} `yaml:"outputs"`
	Runs struct {
		Using string       `yaml:"using"`
		Steps []actionStep `yaml:"steps"`
	} `yaml:"runs"`
}

type actionStep struct {
	ID    string            `yaml:"id"`
	Name  string            `yaml:"name"`
	Uses  string            `yaml:"uses"`
	Shell string            `yaml:"shell"`
	Env   map[string]string `yaml:"env"`
	Run   string            `yaml:"run"`
}

func loadAction(t *testing.T) actionFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var a actionFile
	if err := yaml.Unmarshal(data, &a); err != nil {
		t.Fatalf("action.yml: %v", err)
	}
	return a
}

func (a actionFile) step(t *testing.T, id string) actionStep {
	t.Helper()
	for _, s := range a.Runs.Steps {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("action.yml has no step with id %q", id)
	return actionStep{}
}

// inputVar is the environment variable that carries an input into the script.
func inputVar(input string) string {
	return "INPUT_" + strings.ToUpper(strings.ReplaceAll(input, "-", "_"))
}

// Every input of the action is a flag of "check" with the same name and the
// same default, and is handed to the program.
func TestActionInputsAreCheckFlags(t *testing.T) {
	action := loadAction(t)
	if action.Runs.Using != "composite" {
		t.Fatalf("runs.using = %q, want composite", action.Runs.Using)
	}

	check, _, err := (&app{env: DefaultEnv()}).rootCmd().Find([]string{"check"})
	if err != nil {
		t.Fatal(err)
	}
	// flagDefault returns the default of a flag of "check", its own or one
	// that every command has.
	flagDefault := func(name string) (string, bool) {
		f := check.Flags().Lookup(name)
		if f == nil {
			f = check.InheritedFlags().Lookup(name)
		}
		if f == nil {
			return "", false
		}
		return f.DefValue, true
	}

	step := action.step(t, "check")
	if len(action.Inputs) == 0 {
		t.Fatal("action.yml declares no inputs")
	}
	for name, input := range action.Inputs {
		def, ok := flagDefault(name)
		if !ok {
			t.Errorf("input %q: \"check\" has no flag --%s", name, name)
			continue
		}
		if input.Default != def {
			t.Errorf("input %q: default %q, but the flag's default is %q", name, input.Default, def)
		}
		env := inputVar(name)
		if want := "${{ inputs." + name + " }}"; step.Env[env] != want {
			t.Errorf("input %q: the check step's env has %s = %q, want %q", name, env, step.Env[env], want)
		}
		if want := fmt.Sprintf("add --%s \"$%s\"\n", name, env); !strings.Contains(step.Run, want) {
			t.Errorf("input %q: the check step does not pass it on; want the line %q", name, strings.TrimSpace(want))
		}
	}

	// Nothing is passed on that is not a declared input.
	for env := range step.Env {
		if !strings.HasPrefix(env, "INPUT_") {
			continue
		}
		known := false
		for name := range action.Inputs {
			known = known || inputVar(name) == env
		}
		if !known {
			t.Errorf("the check step's env has %s, which is not a declared input", env)
		}
	}
	if got := strings.Count(step.Run, "\nadd --"); got != len(action.Inputs) {
		t.Errorf("the check step passes on %d flag(s), but there are %d inputs", got, len(action.Inputs))
	}

	// An input is never pasted into a script: that would let its content
	// run as a command.
	for _, s := range action.Runs.Steps {
		if strings.Contains(s.Run, "${{") {
			t.Errorf("step %q uses ${{ }} inside its script; pass the value through env instead", s.Name)
		}
		if s.Run != "" && s.Shell != "bash" {
			t.Errorf("step %q: shell = %q, want bash", s.Name, s.Shell)
		}
	}
}

// The GitHub Marketplace lists the action under its name and description.
// Its form is understood to accept descriptions of up to 125 characters; the
// limit is not in GitHub's documentation, so this keeps to it to be safe.
func TestActionFitsTheMarketplace(t *testing.T) {
	action := loadAction(t)
	if action.Name == "" {
		t.Error("action.yml has no name")
	}
	if n := len([]rune(action.Description)); n == 0 || n > 125 {
		t.Errorf("the description in action.yml has %d characters, want 1 to 125: %q", n, action.Description)
	}
}

// The outputs of the action are exactly the step outputs the program sets.
func TestActionOutputsAreSetByTheProgram(t *testing.T) {
	action := loadAction(t)
	action.step(t, "check")

	file := filepath.Join(t.TempDir(), "output.txt")
	a := &app{env: Env{
		Stderr: os.Stderr,
		Getenv: func(key string) string {
			if key == "GITHUB_OUTPUT" {
				return file
			}
			return ""
		},
	}}
	a.githubIntegration(&report.Report{})
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var set []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		name, _, _ := strings.Cut(line, "=")
		set = append(set, name)
	}
	sort.Strings(set)

	var declared []string
	for name, out := range action.Outputs {
		declared = append(declared, name)
		if want := "${{ steps.check.outputs." + name + " }}"; out.Value != want {
			t.Errorf("output %q: value %q, want %q", name, out.Value, want)
		}
	}
	sort.Strings(declared)

	if strings.Join(set, ",") != strings.Join(declared, ",") {
		t.Errorf("the program sets the step outputs %v, action.yml declares %v", set, declared)
	}
}

// The version is stamped into the program by naming a variable by its full
// path, which starts with the module path. A path that names nothing is
// ignored without an error, so it is checked here.
func TestVersionIsStampedAtTheRightPath(t *testing.T) {
	gomod, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^module\s+(\S+)`).FindSubmatch(gomod)
	if m == nil {
		t.Fatal("go.mod has no module line")
	}
	want := "-X " + string(m[1]) + "/internal/version.Version="

	for _, name := range []string{"action.yml", ".goreleaser.yaml"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("%s does not set the version with %q; has the module been renamed?", name, want)
		}
	}
}

// bash returns the shell that GitHub's runners use for "shell: bash".
func bash(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if runtime.GOOS != "windows" {
		path, err := exec.LookPath("bash")
		if err != nil {
			t.Skip("bash is not installed")
		}
		return path
	}
	// On Windows, "bash" on the PATH may be the launcher of the Windows
	// Subsystem for Linux. The runners use the bash that comes with Git:
	// git.exe is in <Git>\cmd or <Git>\mingw64\bin, bash in <Git>\bin.
	git, _ := exec.LookPath("git")
	dir := filepath.Dir(git)
	for range 3 {
		dir = filepath.Dir(dir)
		candidate := filepath.Join(dir, "bin", "bash.exe")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	t.Skip("the bash that comes with Git for Windows was not found")
	return ""
}

// runStep runs a step's script the way a runner does, and returns its exit
// code and combined output.
func runStep(t *testing.T, shell string, step actionStep, dir string, env map[string]string) (int, string) {
	t.Helper()
	script := filepath.Join(t.TempDir(), "step.sh")
	if err := os.WriteFile(script, []byte(step.Run), 0o755); err != nil {
		t.Fatal(err)
	}
	for name := range step.Env {
		if _, ok := env[name]; !ok {
			t.Fatalf("step %q declares %s in its env, which this test does not set", step.Name, name)
		}
	}
	cmd := exec.Command(shell, "--noprofile", "--norc", "-eo", "pipefail", script)
	cmd.Dir = dir
	cmd.Env = os.Environ()
	for name, value := range env {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return exit.ExitCode(), string(out)
	}
	t.Fatalf("step %q could not be run: %v", step.Name, err)
	return 0, ""
}

// stepOutputs reads the name=value lines a step wrote to GITHUB_OUTPUT.
func stepOutputs(t *testing.T, file string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		name, value, ok := strings.Cut(strings.TrimRight(line, "\r"), "=")
		if !ok {
			t.Fatalf("GITHUB_OUTPUT has the line %q, want name=value", line)
		}
		out[name] = value
	}
	return out
}

// The first step names the version to show and works out the key under which
// the built program is kept.
func TestActionSourceStep(t *testing.T) {
	shell := bash(t)
	step := loadAction(t).step(t, "source")

	// A small source tree to compute keys over.
	tree := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(tree, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example\n")
	write("go.sum", "")
	write("cmd/tool/main.go", "package main\n")
	write("data/deadlines.yaml", "stages: []\n")
	write("data/templates/early-warning.md.tmpl", "text\n")
	write("testdata/fixture.json", "{}\n")
	write("README.md", "read me\n")

	source := func(ref, runnerOS string) map[string]string {
		t.Helper()
		output := filepath.Join(t.TempDir(), "output.txt")
		code, out := runStep(t, shell, step, tree, map[string]string{
			"ACTION_REF":    ref,
			"RUNNER_OS":     runnerOS,
			"GITHUB_OUTPUT": output,
		})
		if code != 0 {
			t.Fatalf("the step failed with exit code %d:\n%s", code, out)
		}
		return stepOutputs(t, output)
	}

	t.Run("version", func(t *testing.T) {
		for ref, want := range map[string]string{
			"v0.1.0":       "0.1.0",
			"v1.2.3-rc.1":  "1.2.3-rc.1",
			"v0":           "v0",
			"main":         "main",
			"feature/x":    "feature/x",
			"3f2a9c0d1e5b": "3f2a9c0d1e5b",
			"":             "",
			// Never handed to the build: it would be read as more options.
			`v1.0.0"x`: "",
		} {
			if got := source(ref, "Linux")["version"]; got != want {
				t.Errorf("version for the ref %q = %q, want %q", ref, got, want)
			}
		}
	})

	t.Run("program name", func(t *testing.T) {
		for runnerOS, want := range map[string]string{"Linux": "reportable", "macOS": "reportable", "Windows": "reportable.exe"} {
			if got := source("v0.1.0", runnerOS)["program"]; got != want {
				t.Errorf("program on %s = %q, want %q", runnerOS, got, want)
			}
		}
	})

	t.Run("key", func(t *testing.T) {
		key := func() string {
			t.Helper()
			k := source("v0.1.0", "Linux")["key"]
			if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(k) {
				t.Fatalf("key = %q, want 40 hexadecimal digits", k)
			}
			return k
		}
		base := key()
		if again := key(); again != base {
			t.Fatalf("the key changed although nothing did: %s, then %s", base, again)
		}
		if other := source("v0.1.1", "Linux")["key"]; other == base {
			t.Error("another version has the same key, so it would reuse this version's program")
		}

		// What is not built into the program does not change the key.
		write("testdata/fixture.json", `{"changed": true}`+"\n")
		write("README.md", "changed\n")
		if k := key(); k != base {
			t.Error("the key changed with a file that is not part of the program")
		}

		// Everything that is built into the program does.
		last := base
		changed := func(what string) {
			t.Helper()
			k := key()
			if k == last {
				t.Errorf("the key did not change after %s, so an old program would be reused", what)
			}
			last = k
		}
		write("cmd/tool/main.go", "package main\n\nfunc main() {}\n")
		changed("changing a Go file")
		write("go.mod", "module example\n\ngo 1.27\n")
		changed("changing go.mod")
		write("go.sum", "example.com/x v1.0.0 h1:abc=\n")
		changed("changing go.sum")
		write("data/deadlines.yaml", "stages: [one]\n")
		changed("changing a data file")
		write("data/templates/early-warning.md.tmpl", "other text\n")
		changed("changing a template")
		write("internal/new/new.go", "package new\n")
		changed("adding a Go file")
		if err := os.Rename(filepath.Join(tree, "internal", "new", "new.go"), filepath.Join(tree, "internal", "new", "renamed.go")); err != nil {
			t.Fatal(err)
		}
		changed("renaming a Go file")
	})

	t.Run("on this repository", func(t *testing.T) {
		output := filepath.Join(t.TempDir(), "output.txt")
		code, out := runStep(t, shell, step, repoRoot, map[string]string{
			"ACTION_REF":    "",
			"RUNNER_OS":     "Linux",
			"GITHUB_OUTPUT": output,
		})
		if code != 0 {
			t.Fatalf("the step failed with exit code %d:\n%s", code, out)
		}
		if k := stepOutputs(t, output)["key"]; len(k) != 40 {
			t.Errorf("key = %q", k)
		}
	})
}

// The last step turns the inputs into the program's arguments and passes its
// exit code on.
func TestActionCheckStep(t *testing.T) {
	shell := bash(t)
	step := loadAction(t).step(t, "check")

	// This test program stands in for reportable; see TestMain. As on a
	// Windows runner, its path mixes the two kinds of slashes.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Dir(self) + "/" + filepath.Base(self)

	run := func(inputs map[string]string, exit int) (int, []string, string) {
		t.Helper()
		argsFile := filepath.Join(t.TempDir(), "args.txt")
		env := map[string]string{
			"REPORTABLE": program,
			stubArgsFile: argsFile,
			stubExitCode: strconv.Itoa(exit),
		}
		for name := range step.Env {
			if strings.HasPrefix(name, "INPUT_") {
				env[name] = ""
			}
		}
		for name, value := range inputs {
			if _, ok := step.Env[inputVar(name)]; !ok {
				t.Fatalf("the check step has no input %q", name)
			}
			env[inputVar(name)] = value
		}
		code, out := runStep(t, shell, step, t.TempDir(), env)
		data, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatalf("the program was not run (exit code %d):\n%s", code, out)
		}
		return code, strings.Split(string(data), "\n"), out
	}
	same := func(got []string, want ...string) {
		t.Helper()
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("arguments:\n  got  %q\n  want %q", got, want)
		}
	}

	t.Run("no inputs: the program's own defaults apply", func(t *testing.T) {
		code, args, _ := run(nil, 0)
		if code != 0 {
			t.Errorf("exit code %d", code)
		}
		same(args, "check")
	})

	t.Run("inputs become flags, with spaces and quotes kept", func(t *testing.T) {
		_, args, _ := run(map[string]string{
			"sbom":            "build output/sbom.cdx.json",
			"product":         `Acme "Edge" Gateway; rm -rf $HOME`,
			"product-version": "2.4.1",
			"fail-on":         "reportable",
			"state-dir":       ".reportable",
			"format":          "text",
		}, 0)
		same(args,
			"check",
			"--sbom", "build output/sbom.cdx.json",
			"--product", `Acme "Edge" Gateway; rm -rf $HOME`,
			"--product-version", "2.4.1",
			"--fail-on", "reportable",
			"--state-dir", ".reportable",
			"--format", "text",
		)
	})

	t.Run("every input", func(t *testing.T) {
		_, args, _ := run(map[string]string{
			"sbom": "a", "dir": "b", "image": "c", "image-archive": "d", "sbom-out": "e",
			"product": "f", "product-version": "g", "fail-on": "h", "state-dir": "i",
			"format": "j", "output": "k",
		}, 0)
		same(args, "check",
			"--sbom", "a", "--dir", "b", "--image", "c", "--image-archive", "d", "--sbom-out", "e",
			"--product", "f", "--product-version", "g", "--fail-on", "h", "--state-dir", "i",
			"--format", "j", "--output", "k")
	})

	t.Run("the program's exit code is the step's", func(t *testing.T) {
		for _, want := range []int{ExitError, ExitNeedsDecision, ExitReportable} {
			if code, _, _ := run(nil, want); code != want {
				t.Errorf("exit code %d, want %d", code, want)
			}
		}
	})
}
