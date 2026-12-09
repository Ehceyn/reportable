# Security

## Reporting a vulnerability in Reportable

Please report it privately, not in a public issue.

On the project's GitHub page, open the **Security** tab and choose
**Report a vulnerability**. That opens a private report that only the
maintainers can see.

Tell us what you found, how to reproduce it, and which version you used
(`reportable --version`). We will confirm that we received it, and tell you
what we plan to do.

## What counts

Reportable reads files that may come from someone else: SBOMs, container
images, and data downloaded from public vulnerability databases. A problem in
how it handles any of them is in scope. So is anything that makes it give a
wrong answer without saying so, for example reporting "no" for a component it
did not actually check.

## What the tool does with your data

See "What leaves your machine" in the [README](README.md).
