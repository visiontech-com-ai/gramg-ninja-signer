# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by
[SignPath Foundation](https://signpath.org/).

## What is signed

Only `GramGNinjaSigner.exe`, built by GitHub Actions (`.github/workflows/build.yml`) from a version tag (`v*`) of
this repository. Nothing built on a personal PC is signed.

## Team

- Committers and reviewers: the members of the [visiontech-com-ai](https://github.com/visiontech-com-ai) organisation
  with write access to this repository.
- Approvers: TO BE FILLED IN (the person who approves each signing request in SignPath).

Everyone with write access uses two-factor sign-in on GitHub and on SignPath.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user
or the person installing or operating it. (The Signer has no network code at all: the GramG Ninja extension sends
the signed file to the portal.)
