# Contributing

Thank you for helping. This tool is about a legal duty with short deadlines,
so being right matters more than being clever. Small, well-explained changes
are the most welcome kind.

You do not need to write Go for the three most useful contributions.

## 1. Correct a deadline or a legal reference

The deadlines are in [data/deadlines.yaml](data/deadlines.yaml).

If a value is wrong, open a pull request that changes it and **quotes the
legal text** you rely on (article, paragraph, and a link to the Official
Journal or to the Commission's guidance).

A test in [internal/deadlines](internal/deadlines/deadlines_test.go) pins the
current values, so your change will fail that test until the test is changed
too. That is deliberate. It means a deadline cannot change without someone
saying so twice.

## 2. Improve a notification draft

The drafts are plain text templates in [data/templates](data/templates). They
follow the fields of the ENISA Single Reporting Platform form.

If the platform's form changes, or a field is described badly, edit the
template. Things to keep:

- the field numbers and names of the platform's glossary, and the glossary
  version named at the top of each draft;
- `{{fill "..."}}` for anything the tool cannot know, so the user sees
  `[FILL IN: ...]` rather than a guess;
- `{{limit N ...}}` around a suggested text for a field with a length limit.

## 3. Add a test case

A test case is a folder under [testdata/fixtures](testdata/fixtures) with two
files:

```
testdata/fixtures/my-case/
  sbom.cdx.json     the SBOM to check (any supported format; the name must start with "sbom.")
  expected.yaml     the answer you expect
```

`expected.yaml` looks like this:

```yaml
# Say in a sentence or two what this case is about.
answer: needs-decision     # yes, no or needs-decision
cases:                     # the vulnerabilities that must be flagged
  - CVE-2021-44228
checked: 2                 # components compared against vulnerability data
unchecked: 0               # components that could not be compared
notes: 0                   # notes that qualify the answer
product: acme-gateway      # product name read from the SBOM
```

A check that has only just found something can never answer `yes`: that takes
a person's decision. So a new fixture expects `no` or `needs-decision`.

The best test cases are real ones: an SBOM, from any tool, for which this tool
gave a wrong answer. Remove anything confidential first. One component is
enough.

The tests run without a network. They replay vulnerability data recorded in
`testdata/osv`. After adding a fixture, record what it needs once, with a
network connection:

```
REPORTABLE_RECORD=1 go test ./internal/cli
```

and commit the new files under `testdata/osv` with your fixture. If your case
involves an exploited vulnerability that is not yet in
`testdata/feeds/kev.json`, copy its entry there from the
[CISA catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

If you cannot run Go, open the pull request anyway and say so. A maintainer
will record the data.

## Changing the code

```
go build -o reportable ./cmd/reportable
go test ./...
go vet ./...
gofmt -l .        # must print nothing
```

Where things are:

| Package | What it does |
|---|---|
| `internal/verdict` | The yes / no / needs-decision rules. Pure: no files, no network, no clock. |
| `internal/deadlines` | The deadlines, worked out from `data/deadlines.yaml`. |
| `internal/cases` | The case file: what was found, decided and submitted. |
| `internal/feeds` | The CISA KEV and ENISA EUVD lists. |
| `internal/sbom` | Reads SBOMs and prepares their components for lookup. |
| `internal/scan` | Runs osv-scanner. |
| `internal/findings` | Joins components' vulnerabilities with the exploited lists. |
| `internal/draft` | Renders the notification drafts. |
| `internal/report` | Text, Markdown and JSON output. |
| `internal/cli` | The commands. |

### The decision logic

`internal/verdict` decides whether something is reportable. A mistake there
tells a manufacturer that it has no duty when it has one, or the reverse.

- Every change to it is reviewed by a maintainer who reads the legal source.
- Every rule cites its basis in the code and has a test.
- It stays free of input and output, so that it can be read in one sitting.

### Two principles the code holds to

**Never a silent "no".** If the tool could not check something, it says so.
A component it cannot identify is listed as not checked. A source it could not
load is named. When in doubt between flagging too much and missing something,
flag.

**Never undo what a person recorded.** A check does not reset the time a
vulnerability was first seen, does not change an assessment, and does not
overwrite a draft.

### Checking SBOM handling against real tools

SBOM tools describe the same package in different ways, and a difference can
make a lookup find nothing. `internal/scan/parity_test.go` compares an SBOM of
a container image with a scan of the image itself. Run it when you change how
SBOMs are read, or to check a tool or distribution that has not been checked
before. The instructions are at the top of that file.

### The GitHub Action and releases

`action.yml` builds the program from its source code and runs `check`. Its
inputs are flags of `check` under the same names.
`internal/cli/action_test.go` fails when the two no longer match, and runs the
action's shell steps. Those tests need bash and git, and are skipped without
them. The CI workflow also runs the action itself, on Linux, macOS and
Windows.

A release is made by pushing a version tag:

```
git tag v0.2.0
git push origin v0.2.0
```

`.github/workflows/release.yml` then builds the programs with
[GoReleaser](https://goreleaser.com) (see `.goreleaser.yaml`) and publishes
them with their checksums. The tag is also the version that users of the
action pin.

The version number is written nowhere in the code. A released program gets it
from the tag when it is built; any other build reads it from what Go records
about the commit it was built from (see `internal/version`).

## Reporting a security problem in the tool

Please do not open a public issue. See [SECURITY.md](SECURITY.md).

## Licence

By contributing you agree that your contribution is licensed under the
Apache License 2.0, as the rest of the project is.
