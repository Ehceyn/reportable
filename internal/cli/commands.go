package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ehceyn/reportable/internal/cases"
	"github.com/Ehceyn/reportable/internal/config"
	"github.com/Ehceyn/reportable/internal/deadlines"
	"github.com/Ehceyn/reportable/internal/draft"
	"github.com/Ehceyn/reportable/internal/model"
	"github.com/Ehceyn/reportable/internal/report"
	"github.com/Ehceyn/reportable/internal/verdict"
	"github.com/Ehceyn/reportable/internal/version"
)

// ---------------------------------------------------------------- decide

func (a *app) decideCmd() *cobra.Command {
	var (
		exploitable, exploited, awareAt, by, note, title string
		isNew                                            bool
	)
	cmd := &cobra.Command{
		Use:   "decide ID [ID...]",
		Short: "Record your assessment of a flagged vulnerability",
		Long: `Decide records the two things only you can establish about a vulnerability
the check has flagged:

  --exploitable   can it be exploited in your product?
  --exploited     is there reliable evidence that it has been exploited in
                  your product?

A report under Article 14 is due only when the second answer is yes. In that
case --aware-at is required: the moment you became aware of the exploitation,
from which the 24-hour and 72-hour deadlines are counted.

Several IDs can be given to record the same assessment for each.

To open a case for a vulnerability the check did not flag, for example one in
your own code, add --new.`,
		Example: `  reportable decide CVE-2021-44228 --exploitable no --note "JNDI lookups are disabled in our build"
  reportable decide CVE-2021-44228 --exploitable yes --exploited no
  reportable decide CVE-2021-44228 --exploited yes --aware-at 2026-12-09T14:30:00Z --by "A. Okafor"
  reportable decide ACME-2026-001 --new --title "Auth bypass in admin API" --exploited yes --aware-at now`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			now := a.now()
			file, cfg, rules, err := a.load()
			if err != nil {
				return err
			}

			var d cases.Decision
			if cmd.Flags().Changed("exploitable") {
				t, ok := model.ParseTri(exploitable)
				if !ok {
					return errUsage("--exploitable must be yes, no or unknown, not %q", exploitable)
				}
				d.Exploitable = &t
			}
			if cmd.Flags().Changed("exploited") {
				t, ok := model.ParseTri(exploited)
				if !ok {
					return errUsage("--exploited must be yes, no or unknown, not %q", exploited)
				}
				d.Exploited = &t
			}
			if cmd.Flags().Changed("aware-at") {
				t, err := parseTime(awareAt, now)
				if err != nil {
					return fmt.Errorf("--aware-at: %w", err)
				}
				d.AwareAt = &t
			}
			d.By, d.Note = strings.TrimSpace(by), strings.TrimSpace(note)

			// Resolve every case first, so that a typo in the third ID does
			// not leave the first two changed.
			var targets []*cases.Case
			for _, id := range args {
				c := file.Find(id)
				switch {
				case c == nil && !isNew:
					_, err := findCase(file, id)
					return fmt.Errorf("%w; to open a case for a vulnerability the check did not flag, add --new", err)
				case c == nil && len(args) > 1:
					return errUsage("--new opens one case at a time")
				case c == nil:
					c = file.NewManual(id, strings.TrimSpace(title), now)
				case isNew:
					return errUsage("case %s already exists; drop --new to change it", c.ID)
				}
				targets = append(targets, c)
			}
			for _, c := range targets {
				if err := c.Decide(d, now); err != nil {
					return fmt.Errorf("%s: %w", c.ID, err)
				}
			}
			if err := file.Save(a.casePath()); err != nil {
				return fmt.Errorf("save the case file: %w", err)
			}

			for _, c := range targets {
				ev := cases.Evaluate(c, rules, now)
				a.printOutcome(ev, cfg, file.Product, now)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&exploitable, "exploitable", "", "can the vulnerability be exploited in your product? yes, no or unknown")
	f.StringVar(&exploited, "exploited", "", "is there reliable evidence it has been exploited in your product? yes, no or unknown")
	f.StringVar(&awareAt, "aware-at", "", `when you became aware of the exploitation, for example 2026-12-09T14:30:00Z, or "now"`)
	f.StringVar(&by, "by", "", "who made the assessment")
	f.StringVar(&note, "note", "", "the reasoning behind the assessment, kept in the case file")
	f.BoolVar(&isNew, "new", false, "open a case for a vulnerability the check did not flag")
	f.StringVar(&title, "title", "", "with --new, a short description of the vulnerability")
	return cmd
}

// printOutcome tells the user what a recorded change means for a case.
func (a *app) printOutcome(ev cases.Evaluation, cfg config.Config, product string, now time.Time) {
	w := a.env.Stdout
	c := ev.Case
	switch ev.Verdict.Answer {
	case verdict.Reportable:
		fmt.Fprintf(w, "%s: REPORTABLE under Article 14.\n", c.ID)
		fmt.Fprintf(w, "  %s\n", ev.Verdict.Reason)
		fmt.Fprintf(w, "  You became aware: %s\n", ev.Verdict.AwareAt.UTC().Format("2006-01-02 15:04 UTC"))
		a.printDeadlines(w, ev, now)
		if ev.Open() {
			var stages []string
			for _, d := range ev.Deadlines {
				if d.State != deadlines.Submitted {
					stages = append(stages, d.Stage.ID)
				}
			}
			written, err := draft.Write(a.stateDir, stages, ev, cfg, product, now, false)
			if err != nil {
				fmt.Fprintf(a.env.Stderr, "reportable: could not write the drafts for %s: %v\n", c.ID, err)
			}
			for _, wr := range written {
				state := "written"
				if wr.Kept {
					state = "already there, left as it is"
				}
				fmt.Fprintf(w, "  Draft: %s (%s)\n", filepath.ToSlash(wr.Path), state)
			}
			fmt.Fprintf(w, "  Submit at %s, then record it: reportable mark %s --submitted <stage>\n", draft.PortalURL, c.ID)
		}
	case verdict.NeedsDecision:
		fmt.Fprintf(w, "%s: still needs a decision.\n", c.ID)
		fmt.Fprintf(w, "  %s\n", ev.Verdict.Reason)
		for _, q := range ev.Verdict.Open {
			fmt.Fprintf(w, "    - %s\n", q)
		}
	default:
		fmt.Fprintf(w, "%s: not reportable.\n", c.ID)
		fmt.Fprintf(w, "  %s\n", ev.Verdict.Reason)
		if ev.Verdict.Basis != "" {
			fmt.Fprintf(w, "  Basis: %s\n", ev.Verdict.Basis)
		}
		if ev.Verdict.Rule == verdict.RuleNotExploited {
			fmt.Fprintf(w, "  Still required: fix or mitigate the vulnerability, and tell the component's maintainer if they do not know.\n")
		}
	}
}

func (a *app) printDeadlines(w io.Writer, ev cases.Evaluation, now time.Time) {
	rep := report.Report{Evaluations: []cases.Evaluation{ev}, GeneratedAt: now}
	for _, line := range rep.DeadlineLines(ev) {
		fmt.Fprintf(w, "    %s\n", line)
	}
}

// ---------------------------------------------------------------- mark

func (a *app) markCmd() *cobra.Command {
	var submitted, at, fixAvailable string
	cmd := &cobra.Command{
		Use:   "mark ID",
		Short: "Record progress on a reportable case",
		Long: `Mark records two kinds of progress on a reportable case:

  --submitted STAGE     a notification was submitted on the reporting platform.
                        STAGE is early-warning, notification or final-report.
                        Add --at for the time of submission (default: now).

  --fix-available TIME  a corrective or mitigating measure for your product
                        became available. The final report is due 14 days
                        after this moment.`,
		Example: `  reportable mark CVE-2021-44228 --submitted early-warning
  reportable mark CVE-2021-44228 --submitted notification --at 2026-12-10T09:00:00Z
  reportable mark CVE-2021-44228 --fix-available 2026-12-12T16:00:00Z`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			now := a.now()
			file, _, rules, err := a.load()
			if err != nil {
				return err
			}
			c, err := findCase(file, args[0])
			if err != nil {
				return err
			}
			if submitted == "" && fixAvailable == "" {
				return errUsage("give --submitted or --fix-available")
			}
			if at != "" && submitted == "" {
				return errUsage("--at gives the time of a submission; use it together with --submitted")
			}

			if fixAvailable != "" {
				t, err := parseTime(fixAvailable, now)
				if err != nil {
					return fmt.Errorf("--fix-available: %w", err)
				}
				if err := c.SetFixAvailable(t, now); err != nil {
					return err
				}
			}
			if submitted != "" {
				stage, err := stageID(submitted)
				if err != nil {
					return err
				}
				when := now
				if at != "" {
					if when, err = parseTime(at, now); err != nil {
						return fmt.Errorf("--at: %w", err)
					}
				}
				if err := c.MarkSubmitted(stage, when, now, rules); err != nil {
					return err
				}
			}
			if err := file.Save(a.casePath()); err != nil {
				return fmt.Errorf("save the case file: %w", err)
			}

			ev := cases.Evaluate(c, rules, now)
			w := a.env.Stdout
			fmt.Fprintf(w, "%s: recorded.\n", c.ID)
			a.printDeadlines(w, ev, now)
			if ev.Verdict.Answer == verdict.Reportable && !ev.Open() {
				fmt.Fprintf(w, "  All three notifications are recorded as submitted. Nothing further is due for this case.\n")
			}
			if fixAvailable != "" && ev.Verdict.Answer == verdict.Reportable {
				// The final-report draft may have been written before its due
				// date was known. It is not replaced silently: the user may
				// have filled it in.
				if _, err := os.Stat(draft.Path(a.stateDir, c.ID, deadlines.FinalReport)); err == nil {
					fmt.Fprintf(w, "  The final-report draft was written before this date was recorded. To put the date in it:\n")
					fmt.Fprintf(w, "    reportable draft %s --stage final-report --force   (replaces the file, including your edits)\n", c.ID)
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&submitted, "submitted", "", "the notification that was submitted: early-warning, notification or final-report")
	f.StringVar(&at, "at", "", `with --submitted, when it was submitted (default: now)`)
	f.StringVar(&fixAvailable, "fix-available", "", `when a corrective or mitigating measure became available, or "now"`)
	return cmd
}

// stageID accepts the stage names people are likely to type.
func stageID(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "early-warning", "early_warning", "earlywarning", "ew", "24h":
		return deadlines.EarlyWarning, nil
	case "notification", "72h", "72-hour-notification", "72-hour", "vulnerability-notification":
		return deadlines.Notification, nil
	case "final-report", "final_report", "finalreport", "final", "fr":
		return deadlines.FinalReport, nil
	}
	return "", errUsage("unknown stage %q; use early-warning, notification or final-report", s)
}

// ---------------------------------------------------------------- status

func (a *app) statusCmd() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show every case on record, with its answer and its deadlines",
		Long: `Status reads the case file and shows where each case stands. It does not
contact any server and does not look for new vulnerabilities; use "check"
for that.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			switch format {
			case "text", "markdown", "json":
			default:
				return errUsage("--format must be text, markdown or json, not %q", format)
			}
			now := a.now()
			file, cfg, rules, err := a.load()
			if err != nil {
				return err
			}
			if len(file.Cases) == 0 && format == "text" {
				fmt.Fprintln(a.env.Stdout, "No cases on record. Run \"reportable check\" to look for exploited vulnerabilities.")
				return nil
			}
			rep := &report.Report{
				ToolVersion: version.Version,
				GeneratedAt: now,
				ProductName: firstNonEmpty(cfg.Product, file.Product),
				Evaluations: file.EvaluateAll(rules, now),
				StateDir:    filepath.ToSlash(a.stateDir),
			}
			return a.emit(rep, format, "")
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "output format: text, markdown or json")
	return cmd
}

// ---------------------------------------------------------------- draft

func (a *app) draftCmd() *cobra.Command {
	var (
		stage  string
		force  bool
		stdout bool
	)
	cmd := &cobra.Command{
		Use:   "draft ID",
		Short: "Write the notification drafts for a reportable case",
		Long: `Draft writes the three notifications for a reportable case as text files,
field by field in the order of the ENISA Single Reporting Platform's form, with
what the tool knows filled in and the rest marked [FILL IN].

The platform has no upload and no API: the values are entered by hand.

A draft that already exists is left untouched unless --force is given.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			now := a.now()
			file, cfg, rules, err := a.load()
			if err != nil {
				return err
			}
			c, err := findCase(file, args[0])
			if err != nil {
				return err
			}
			ev := cases.Evaluate(c, rules, now)
			if ev.Verdict.Answer != verdict.Reportable {
				return fmt.Errorf("%s is not recorded as reportable, so no notification is due. %s", c.ID, ev.Verdict.Reason)
			}

			stages := draft.Stages
			if stage != "" {
				id, err := stageID(stage)
				if err != nil {
					return err
				}
				stages = []string{id}
			}

			if stdout {
				for _, s := range stages {
					text, err := draft.Render(s, ev, cfg, file.Product, now)
					if err != nil {
						return err
					}
					fmt.Fprintln(a.env.Stdout, text)
				}
				return nil
			}

			written, err := draft.Write(a.stateDir, stages, ev, cfg, file.Product, now, force)
			if err != nil {
				return err
			}
			for _, wr := range written {
				if wr.Kept {
					fmt.Fprintf(a.env.Stdout, "Kept    %s (already there; use --force to replace it)\n", filepath.ToSlash(wr.Path))
				} else {
					fmt.Fprintf(a.env.Stdout, "Wrote   %s\n", filepath.ToSlash(wr.Path))
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&stage, "stage", "", "only this notification: early-warning, notification or final-report")
	f.BoolVar(&force, "force", false, "replace drafts that already exist")
	f.BoolVar(&stdout, "stdout", false, "print the drafts instead of writing files")
	return cmd
}

// ---------------------------------------------------------------- init

func (a *app) initCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create the settings file that pre-fills the notification drafts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := a.configPath()
			if _, err := os.Stat(path); err == nil {
				fmt.Fprintf(a.env.Stdout, "%s already exists; left as it is.\n", filepath.ToSlash(path))
				return nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := os.MkdirAll(a.stateDir, 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(config.Template), 0o644); err != nil {
				return err
			}
			fmt.Fprintf(a.env.Stdout, "Wrote %s. Fill in your company and product, then run \"reportable check\".\n", filepath.ToSlash(path))
			fmt.Fprintf(a.env.Stdout, "Commit the %s directory: it is your record of what was found and decided.\n", filepath.ToSlash(a.stateDir))
			return nil
		},
	}
}
