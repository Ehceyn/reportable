# Reportable

[![Listed on the GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Reportable%20CRA%20check-2ea44f?logo=github)](https://github.com/marketplace/actions/reportable-cra-check)

Reportable tells a manufacturer whether an exploited vulnerability in its
product must be reported under Article 14 of the EU Cyber Resilience Act (CRA),
keeps track of the deadlines, and drafts the three notifications.

It takes an SBOM, a source directory or a container image, and answers one
question:

> **Reportable under Article 14: yes, no, or needs a human decision?**

Every answer comes with its reason and the legal text it rests on.

Reportable is a single program with no server. It runs on a laptop and in CI.

A hosted version for teams is being built: it keeps watching your products
and tracks the deadlines in a browser. If you would use it,
[say so in this discussion](https://github.com/Ehceyn/reportable/discussions/2).

**It is not legal advice.** It helps you find and track reporting duties. The
decision and the report are yours.

## What it looks like

(Output shortened.)

```
$ reportable check --sbom sbom.cdx.json

Product:  acme-gateway 2.4.1
Checked:  sbom.cdx.json (CycloneDX JSON)
          2 components compared against the OSV vulnerability database
          CISA KEV: 1,815 exploited vulnerabilities, release 2026.12.08
          ENISA EUVD: 1,860 exploited vulnerabilities

DECISION NEEDED (1)
  Each of these is publicly known to be exploited and affects a component of your product.
  You must report one only if it can be exploited in your product AND has been exploited
  in your product (Commission guidance C/2026/6013, paragraph 218). Only you can establish that.

  CVE-2021-44228  Apache Log4j2 Remote Code Execution Vulnerability  [new]
    In:        org.apache.logging.log4j:log4j-core 2.14.1
    Exploited: CISA KEV since 2021-12-10 (known use in ransomware campaigns); ENISA EUVD since 2021-12-10
    Flagged:   2026-12-09 15:13 UTC (less than a minute ago). Assess it promptly.
    Decide:    reportable decide CVE-2021-44228 --exploitable yes|no --exploited yes|no

Reportable under Article 14: NEEDS A HUMAN DECISION
```

Once you record that the vulnerability has been exploited in your product, the
clock starts from the moment you became aware:

```
$ reportable decide CVE-2021-44228 --exploited yes --aware-at 2026-12-09T15:13:00Z

CVE-2021-44228: REPORTABLE under Article 14.
  You became aware: 2026-12-09 15:13 UTC
    Early warning:         due 2026-12-10 15:13 UTC, in 24 hours (Article 14(2)(a))
    72-hour notification:  due 2026-12-12 15:13 UTC, in 3 days (Article 14(2)(b))
    Final report:          due 14 days after a fix or mitigation is available (none recorded yet)
  Draft: .reportable/drafts/CVE-2021-44228/1-early-warning.md (written)
  Draft: .reportable/drafts/CVE-2021-44228/2-72-hour-notification.md (written)
  Draft: .reportable/drafts/CVE-2021-44228/3-final-report.md (written)
```

## Why the tool never says "yes" by itself

A vulnerability being on a public list of exploited vulnerabilities does not,
by itself, create a duty to report. The Commission's guidance on the CRA
(C/2026/6013, paragraph 218) says a manufacturer does not have to notify an
actively exploited vulnerability in a component when the vulnerability

1. cannot be exploited in its product, or
2. has not been exploited in its product.

Neither can be read from an SBOM. So Reportable does the part a program can
do, and hands the rest to a person:

| What is known | Answer | Basis |
|---|---|---|
| No component has a vulnerability on a list of exploited vulnerabilities | **no** | Article 14(1) |
| A component has one, and nobody has assessed it yet | **needs a human decision** | Guidance, paragraph 218 |
| You recorded: it cannot be exploited in our product | **no** | Guidance, paragraph 218(i) |
| You recorded: it can be, but has not been exploited in our product | **no** (fix it anyway) | Guidance, paragraph 218(ii) |
| You recorded: it has been exploited in our product | **yes**, with deadlines | Article 14(1) and (2) |
| You became aware before 11 September 2026 | **no** | Guidance, paragraph 217 |

This logic lives in one small package, [internal/verdict](internal/verdict),
with a test for every row.

## Install

Download the program for your system from the
[releases page](https://github.com/Ehceyn/reportable/releases), unpack it and
put `reportable` somewhere on your `PATH`. There are builds for Linux, macOS
and Windows, each for Intel/AMD (`amd64`) and ARM (`arm64`) processors. Every
release has a `checksums.txt` with the SHA-256 checksum of each download.

Or build it yourself, with Go 1.27.3 or newer:

```
go install github.com/Ehceyn/reportable/cmd/reportable@latest
```

or from a checkout:

```
git clone https://github.com/Ehceyn/reportable
cd reportable
go build -o reportable ./cmd/reportable
```

`reportable --version` says which version you have. Every report and every
draft names it too.

## Use

```
reportable init                      # optional: settings that pre-fill the drafts
reportable check --sbom sbom.cdx.json
reportable decide CVE-2021-44228 --exploitable no --note "JNDI lookups are disabled in our build"
reportable status
```

### `check`: look for exploited vulnerabilities

```
reportable check --sbom sbom.cdx.json       # an SBOM you already have
reportable check --dir .                    # a source tree: lockfiles and manifests
reportable check --image-archive image.tar  # a container image saved with "docker save"
reportable check --image acme/gateway:2.4.1 # an image, through the docker command
```

SBOMs can be CycloneDX (JSON or XML) or SPDX 2.x (JSON, tag-value, YAML or
RDF). The format is recognised from the content, so the file can have any
name. With `--dir` or an image, add `--sbom-out sbom.cdx.json` to keep the
component list as a CycloneDX SBOM.

`check` compares the components with the
[OSV](https://osv.dev) vulnerability database, and the vulnerabilities found
with two lists of vulnerabilities known to be exploited: the
[CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
and the [ENISA EU Vulnerability Database](https://euvd.enisa.europa.eu).

Every flagged vulnerability becomes a *case* in `.reportable/cases.yaml`, with
the time it was first seen. Running `check` again never resets that time and
never changes what you decided.

Other flags: `--format text|markdown|json`, `--output FILE`,
`--product NAME`, `--product-version VERSION`, `--fail-on`, `--no-euvd`,
`--kev-file`, `--euvd-file`, `--no-cache`. See `reportable check --help`.

### `decide`: record your assessment

```
reportable decide CVE-2021-44228 --exploitable no --note "why"
reportable decide CVE-2021-44228 --exploitable yes --exploited no
reportable decide CVE-2021-44228 --exploited yes --aware-at 2026-12-09T14:30:00Z --by "A. Okafor"
```

`--exploited yes` requires `--aware-at`: the moment you became aware of the
exploitation. The 24-hour and 72-hour deadlines are counted from it, not from
the moment you typed the command. Times need a time zone
(`2026-12-09T14:30:00Z`, `2026-12-09T15:30:00+01:00`, `"2026-12-09 14:30 UTC"`,
or `now`).

A vulnerability in your own code is on no public list. Open a case for it by
hand:

```
reportable decide ACME-2026-001 --new --title "Auth bypass in the admin API" --exploited yes --aware-at now
```

### `draft`: the notifications

When a case becomes reportable, three drafts are written to
`.reportable/drafts/<ID>/`: the early warning, the 72-hour notification and
the final report. Each follows the fields of the ENISA Single Reporting
Platform form, with what the tool knows filled in and the rest marked
`[FILL IN]`.

The platform (<https://portal.cra-srp.enisa.europa.eu>) has no upload and no
API. You enter the values by hand; the drafts are there so that the thinking
is done before you open the form.

A draft that exists is never overwritten, because you may have edited it.
`reportable draft ID --stage final-report --force` writes one again.

### `mark`: record progress

```
reportable mark CVE-2021-44228 --submitted early-warning
reportable mark CVE-2021-44228 --submitted notification --at 2026-12-10T09:00:00Z
reportable mark CVE-2021-44228 --fix-available 2026-12-11T16:00:00Z
reportable mark CVE-2021-44228 --submitted final-report
```

The final report is due 14 days after a corrective or mitigating measure is
available, so its deadline is only known once you record that with
`--fix-available`.

### `status`: where every case stands

`reportable status` reads the case file and prints every case with its answer
and its deadlines. It contacts no server.

## The deadlines

| Notification | Due | Legal basis |
|---|---|---|
| Early warning | 24 hours after becoming aware | Article 14(2)(a) |
| 72-hour notification | 72 hours after becoming aware | Article 14(2)(b) |
| Final report | 14 days after a corrective or mitigating measure is available | Article 14(2)(c) |

Article 14 applies from 11 September 2026. The values are in
[data/deadlines.yaml](data/deadlines.yaml), a plain file anyone can read and
correct, and a test pins them so they cannot change by accident.

## What is kept, and where

Everything lives in one directory, `.reportable/` by default
(`--state-dir` changes it):

```
.reportable/
  config.yaml      optional settings: manufacturer, product, Member States
  cases.yaml       one entry per flagged vulnerability, with its full history
  drafts/<ID>/     the notification drafts
```

**Commit this directory.** `cases.yaml` records when each vulnerability was
first detected, what was decided, by whom, and when each notification was
submitted. With version control behind it, that is your evidence of how you
handled the case.

## In CI

Run the check on a schedule, not only on a push: a vulnerability in a release
you shipped months ago can be added to a list of exploited vulnerabilities
tomorrow.

Exit codes of `check`:

| Code | Meaning |
|---|---|
| 0 | Nothing to do |
| 2 | A flagged vulnerability needs a decision |
| 3 | A report is due and not every notification is submitted |
| 1 | The check itself failed |

`--fail-on reportable` exits 0 for code 2; `--fail-on never` always exits 0
unless the check failed.

### GitHub Actions

The action is listed on the
[GitHub Marketplace](https://github.com/marketplace/actions/reportable-cra-check).

```yaml
- uses: Ehceyn/reportable@v0.1.1
  with:
    sbom: sbom.cdx.json
```

The inputs are flags of `check`, under the same names: `sbom`, `dir`, `image`,
`image-archive`, `sbom-out`, `product`, `product-version`, `fail-on`,
`state-dir`, `format` and `output`. The action writes the report to the job
summary and sets the outputs `answer` (`yes`, `no` or `needs-decision`) and
`open-cases`.

Pin a release, as above, and not a branch: every report names the version
that made it, and the reports are part of your record.

The first time a version runs, the action builds the program from its source
code. That takes a few minutes and sets up Go for the rest of the job. The
program is then kept in the workflow cache, and later runs start at once.

A complete workflow that runs daily and commits the case file is in
[examples/github-workflow.yml](examples/github-workflow.yml).

## What the tool cannot see

Read this before relying on a "no".

- **Components it cannot identify.** A component with no package URL, or with
  one of a kind the OSV database does not cover (commercial software, a
  `pkg:generic` URL, a CPE only, RPM packages in an SBOM), cannot be checked.
  Such components are listed under "NOT CHECKED" in every report, and the
  final answer says that it does not cover them.
- **Operating-system packages in an SBOM that does not name source packages.**
  Debian, Ubuntu and Alpine record vulnerabilities under the *source* package
  (`glibc`), while an SBOM lists the *installed* packages (`libc6`). Reportable
  reads the source package from the places Syft, Trivy and osv-scanner record
  it. If an SBOM names no source packages at all, the report says so in a
  note. Scanning the image itself (`--image-archive`) does not have this limit.
- **Vulnerabilities not yet in a public database.** A vulnerability that only
  you know about, in your own code or reported to you privately, will not be
  found. Open a case for it by hand with `decide --new`.
- **Whether a vulnerability can be, or has been, exploited in your product.**
  That is the human decision.
- **Severe incidents.** Article 14(3) also requires reporting of severe
  incidents affecting the security of the product. That is a different duty
  with its own form, and this tool does not cover it.
- **SPDX 3.** Export SPDX 2.3 or CycloneDX instead.

## What leaves your machine

- The lists of exploited vulnerabilities are downloaded from CISA and ENISA,
  and kept for six hours in your user cache directory. If cisa.gov cannot be
  reached, the CISA list is taken from CISA's own copy on GitHub
  ([cisagov/kev-data](https://github.com/cisagov/kev-data)), and the report
  says so.
- The names and versions of your components are sent to the OSV API
  (`api.osv.dev`, run by Google) to look up their vulnerabilities. Your product
  name, your settings and your case file are not sent anywhere.
- A scan of a source directory that has a Maven `pom.xml` also asks
  [deps.dev](https://deps.dev) for the dependency tree.

`--kev-file` and `--euvd-file` read the lists from files instead. The OSV
lookup needs a network connection; there is no fully offline mode yet.

## How it is built

The vulnerability matching is done by Google's
[osv-scanner](https://github.com/google/osv-scanner), used as a library. The
parts specific to the CRA are small and separate:

| Package | What it does |
|---|---|
| [internal/verdict](internal/verdict) | The yes / no / needs-decision logic. No input or output, only rules. |
| [internal/deadlines](internal/deadlines) | Works out the three deadlines from [data/deadlines.yaml](data/deadlines.yaml). |
| [internal/feeds](internal/feeds) | Loads the CISA KEV and ENISA EUVD lists. |
| [internal/sbom](internal/sbom) | Reads SBOMs and prepares their components for lookup. |
| [internal/cases](internal/cases) | The case file. |
| [data/templates](data/templates) | The notification drafts, as plain text templates. |

## Contributing

You do not need to write Go to help. Correcting a deadline, improving the
wording of a draft, or adding a test case (an SBOM and the answer you expect)
are all changes to plain files. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Sources

- Regulation (EU) 2024/2847 (Cyber Resilience Act), Article 14.
- Commission guidance on the application of the Cyber Resilience Act,
  C/2026/6013, paragraphs 213, 217 and 218.
- ENISA Single Reporting Platform, field glossary version 1.7
  (27 November 2026), which the drafts follow.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
