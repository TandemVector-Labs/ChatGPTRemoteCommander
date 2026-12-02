# Release Train 0.12 — 0.12.0-dev.89 source candidate (NoPromote)

This is the planned first public Remote Commander release, not an admitted
or published Stable package. The current source is 0.12.0-dev.89.

## Authoritative release state

The [canonical release manifest](release-train-0.12.json) remains
INTEGRATION_CANDIDATE_NOT_FINAL, with release, installation promotion and
automatic updates unapproved. The manifest is not publication authority.
See [v0.12 release admission](RELEASE_0.12.0.md) for required evidence and
the exact Windows publisher-signature exception.

NoPromote: do not publish v0.12.0, retarget Latest, rewrite public history,
or start unattended fleet updates until operational admission is complete.

## Single integration queue

The organization `main` branch is the single source-integration authority for
Remote Commander Core 0.12, after merging organization PR #4. Earlier MMZ track 1/2/3 branches and Emad
feature branches are source/evidence history, not separate release trains.
All future changes require one coordinated `main` writer, exact expected
parent SHA, and source/CI/CodeQL and independent owner-native acceptance.
This governance consolidation grants no deployment or publication approval.

## Independent acceptance

- Exact immutable source and native NSIS/DEB artifacts, SHA-256 and trusted
  GitHub Sigstore provenance with a separate unsigned Windows disclosure.
- Required hosted Windows/Linux CI, installer qualification and R157
  candidate-first updater safety without early promotion.
- Real owner-approved G1/J01 revocation and signed Worker renewal, mTLS
  routing, authorized tools and correct credential/profile separation.
- Protected ChatGPT system_status, GUI/desktop and headless positive and
  negative outcomes, boot/login recovery and rollback.
- Eight known host identities qualified individually, including offline
  hosts only after independent installed evidence.
- Separate explicit owner publication approval, then first public v0.12.0
  package set and controlled migration; one local QA success is insufficient.

## Installation

See [native installer contract](UNIVERSAL_INSTALLER_V012.md),
[onboarding](../START_HERE.md) and [Work/Plugin setup](../WORK_SETUP.md).
Only the version-matched admitted Windows NSIS and Debian-family Linux DEB
packages qualify. Do not use a legacy ZIP, unverified Latest script, or
privileged permission bypass.

Private engineering chronology and previous QA revisions are retained
in the source archives, not presented as public release evidence.
