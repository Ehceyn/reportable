// Package cli is the command-line interface.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ehceyn/reportable/internal/cases"
	"github.com/Ehceyn/reportable/internal/config"
	"github.com/Ehceyn/reportable/internal/deadlines"
	"github.com/Ehceyn/reportable/internal/version"
)

// Exit codes. They let a CI job tell "nothing to do" from "a person must
// look at this" without parsing the output.
const (
	ExitOK            = 0
	ExitError         = 1
	ExitNeedsDecision = 2
	ExitReportable    = 3
)

// Env is everything the commands take from their surroundings. Tests replace
// it to run the commands without a network, a real clock or a real terminal.
type Env struct {
	Stdout io.Writer
	Stderr io.Writer
	// Now is the clock.
	Now func() time.Time
	// HTTPClient, when set, is used for every outgoing request.
	HTTPClient *http.Client
	// Getenv reads environment variables.
	Getenv func(string) string
	// CacheDir overrides where downloaded feeds are kept.
	CacheDir string
}

// DefaultEnv is the environment of a normal run.
func DefaultEnv() Env {
	return Env{
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Now:    time.Now,
		Getenv: os.Getenv,
	}
}

// app carries state shared by the commands of one run.
type app struct {
	env      Env
	stateDir string
	verbose  bool
	exit     int
}

// Run executes the program with the given arguments and returns its exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Stdout == nil {
		env.Stdout = io.Discard
	}
	if env.Stderr == nil {
		env.Stderr = io.Discard
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}

	a := &app{env: env}
	root := a.rootCmd()
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(env.Stderr, "reportable: "+err.Error())
		return ExitError
	}
	return a.exit
}

// rootCmd builds the program's commands and flags.
func (a *app) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "reportable",
		Short: "Find out whether an exploited vulnerability in your product must be reported under the EU Cyber Resilience Act",
		Long: `Reportable checks the components of a product against the public lists of
vulnerabilities that are being exploited, tells you whether a report under
Article 14 of the EU Cyber Resilience Act is due, tracks the deadlines, and
drafts the notifications.

It is not legal advice.`,
		Version:       version.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(a.env.Stdout)
	root.SetErr(a.env.Stderr)
	root.CompletionOptions.DisableDefaultCmd = true
	root.PersistentFlags().StringVar(&a.stateDir, "state-dir", ".reportable", "directory holding the case file, the settings and the drafts")
	root.PersistentFlags().BoolVarP(&a.verbose, "verbose", "v", false, "show progress and the scanner's own messages")

	root.AddCommand(a.checkCmd(), a.decideCmd(), a.markCmd(), a.statusCmd(), a.draftCmd(), a.initCmd())
	return root
}

func (a *app) now() time.Time {
	return a.env.Now().UTC().Truncate(time.Second)
}

func (a *app) casePath() string   { return filepath.Join(a.stateDir, cases.FileName) }
func (a *app) configPath() string { return filepath.Join(a.stateDir, config.FileName) }

// logger returns where progress messages go: to stderr when --verbose is
// set, nowhere otherwise.
func (a *app) logger() *slog.Logger {
	if !a.verbose {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(slog.NewTextHandler(a.env.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// progress prints a one-line status message when --verbose is set.
func (a *app) progress(format string, args ...any) {
	if a.verbose {
		fmt.Fprintf(a.env.Stderr, format+"\n", args...)
	}
}

// load reads the three things almost every command needs.
func (a *app) load() (*cases.File, config.Config, *deadlines.Rules, error) {
	rules, err := deadlines.Load()
	if err != nil {
		return nil, config.Config{}, nil, err
	}
	cfg, err := config.Load(a.configPath())
	if err != nil {
		return nil, config.Config{}, nil, err
	}
	file, err := cases.Load(a.casePath())
	if err != nil {
		return nil, config.Config{}, nil, err
	}
	return file, cfg, rules, nil
}

// findCase looks a case up and explains what exists when it is missing.
func findCase(file *cases.File, id string) (*cases.Case, error) {
	if c := file.Find(id); c != nil {
		return c, nil
	}
	if len(file.Cases) == 0 {
		return nil, fmt.Errorf("there is no case %s; the case file is empty (run \"reportable check\" first)", id)
	}
	ids := make([]string, 0, len(file.Cases))
	for _, c := range file.Cases {
		ids = append(ids, c.ID)
	}
	return nil, fmt.Errorf("there is no case %s; known cases: %s", id, strings.Join(ids, ", "))
}

// parseTime reads a point in time given on the command line. A time zone is
// required, because a legal deadline is counted from it.
func parseTime(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if strings.EqualFold(s, "now") {
		return now, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z07:00"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	if rest, ok := strings.CutSuffix(strings.ToUpper(s), " UTC"); ok {
		for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:04:05", "2006-01-02T15:04"} {
			if t, err := time.ParseInLocation(layout, rest, time.UTC); err == nil {
				return t, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("cannot read %q as a time; write it with a time zone, for example 2026-12-09T14:30:00Z, 2026-12-09T15:30:00+01:00 or \"2026-12-09 14:30 UTC\", or write \"now\"", s)
}

// errUsage marks a mistake in how a command was called.
func errUsage(format string, args ...any) error {
	return errors.New(fmt.Sprintf(format, args...))
}
