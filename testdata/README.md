# Test data

The tests read these files instead of contacting any server.

Part of this folder is copied from public databases. Those files keep the
licence of the database they come from. They are not covered by the Apache
licence of the rest of the project.

| Files | What they are | Source and licence |
|---|---|---|
| `osv/vulns/GHSA-*.json` | Vulnerability records, as the [OSV](https://osv.dev) API returns them | GitHub Advisory Database, [CC-BY 4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md) |
| `osv/vulns/DEBIAN-*.json`, `DSA-*.json`, `DLA-*.json` | The same | Debian Security Advisories, converted by OSV.dev, [CC-BY 4.0](https://github.com/google/osv.dev/blob/master/vulnfeeds/DATA_LICENSE.md) |
| `osv/vulns/ALPINE-*.json` | The same | Alpine SecDB, converted by OSV.dev, [CC-BY-SA 4.0](https://secdb.alpinelinux.org/license.txt) |
| `osv/queries/*.json` | The OSV API's answers to the questions the tests ask: which of the records above affect a package | OSV.dev |
| `feeds/kev.json` | A few entries of the [CISA Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CISA, [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) |
| `feeds/euvd.json` | A few entries of the [ENISA EU Vulnerability Database](https://euvd.enisa.europa.eu) | ENISA. The entries remain subject to ENISA's terms of reuse. |
| `fixtures/`, `dirs/` | SBOMs, lockfiles and expected answers written for this project. Some SBOMs list packages of public container images. | Apache 2.0, as the rest of the project |

The licences in the first three rows are the ones OSV names for each source
on its [data sources page](https://google.github.io/osv.dev/data/), checked on
11 December 2026.

The files under `osv/` are recorded from the live API, not written by hand.
[CONTRIBUTING.md](../CONTRIBUTING.md) says how to record more.
