# Code signing policy

Releases of GramG Ninja Signer are **not code-signed yet**. Windows and Chrome may warn when the exe is downloaded or
opened. Until releases are signed, check the exe against the SHA-256 in its release notes, or build it from this
repository with `build.bat`.

## What is built and published

Only `GramGNinjaSigner.exe`, built by GitHub Actions (`.github/workflows/build.yml`) from a version tag (`v*`) of
this repository and attached to that tag's release with its SHA-256. When code signing is in place, only these
builds will be signed: nothing built on a personal PC.

## Team

- Committers and reviewers: the members of the [visiontech-com-ai](https://github.com/visiontech-com-ai) organisation
  with write access to this repository.
- Approver of releases: Pravakar Senapati.

Everyone with write access uses two-factor sign-in on GitHub.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user
or the person installing or operating it. (The Signer has no network code at all: the GramG Ninja extension sends
the signed file to the portal. A PIN typed in the GramG Ninja panel is held in memory only and never leaves the PC.)
