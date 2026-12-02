# Remote Commander — organization information only

**Source/release status:** Documentation-only organizational landing page. **No active application source, installer, CI pipeline, auto-update feed or production release is authorized in this repository at this stage.**

## Authoritative development and release

- **Primary development and release:** [GOD13emad/ChatGPTRemoteCommander](https://github.com/GOD13emad/ChatGPTRemoteCommander).
- **All development, developer contributions, CodeQL remediation, integrations, Windows/Linux/headless qualification and release acceptance must complete in the personal repository first.**
- **Current planned development display sequence:** `0.12.0.89`, `0.12.0.90`, ... . To keep npm/Electron compatible, internal package SemVer uses `0.12.0-dev.89`, `0.12.0-dev.90`, ... with a one-to-one mapping in the personal release manifest. A development build is not Stable.
- **First planned Stable:** `v0.12.1`, published and independently accepted **in personal GitHub first**. The first accepted organizational content release may mirror **only that exact verified Stable** source/build, after reviewed, non-force synchronization.
- **Roadmap:** qualified `0.12.x` maintenance → `0.13.x` → subsequent releases toward `1.0.0`.

### Acceptance before any organization product code

Personal source must pass exact-commit reviewed integration; official CodeQL/security; Windows/Linux/headless CI, supported and pinned dependencies; HTTPS/mTLS; native owner G01/J01; signed worker; installation, safe migration/rollback, artifact hashes and release provenance; real fleet acceptance. No metadata edit, CI artifact or historical tag substitutes for an accepted release.

## What happened to the earlier organization work?

The current organizational working tree is intentionally reduced to this explanation only. Earlier organizational Git commits, PRs and releases (if any), including security/integration drafts, are **historical review/provenance inputs** and are not an active product, update source or independent developer mainline. Their unique unmerged changes must be reviewed and forward-ported into the personal repository before any retirement; do not restore obsolete executable source merely because a historical branch exists.

- [Personal developer governance PR #798](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/798) — routes all development/release work to personal and records version-policy changes.
- [Personal integration PR #797](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/797) — active technical candidate, still NoPromote.
- [Organization coordination issue #134](https://github.com/TandemVector-Labs/ChatGPTRemoteCommander/issues/134) — routing notice, not an alternate source of authority.

**Do not install from this organizational repository, use its old `main` binaries as a current build, or publish a prerelease here.** Once a personal Stable `v0.12.1` passes independently, the organization will be populated only from that exact approved source and its release provenance.

_Last owner policy clarification: 2026-12-02. Active release authority: `GOD13emad/ChatGPTRemoteCommander/docs/RELEASE_AUTHORITY.md`._
