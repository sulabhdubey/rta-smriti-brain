# Rta-Smriti Brain v1.1.0-alpha.15

**Alpha prerelease.** Verified project recovery. Python package `1.1.0a15`.
Previous public release: v1.1.0-alpha.14.

## Resume on the right version

A fresh index can still describe an older checkout. Rta-Smriti now compares the
checkout with its locally known tracking branch or an explicit release, branch
or commit. It does not fetch or switch branches. A matched revision triggers a
bounded comparison of retrieved file evidence. If it changed or cannot be
checked, the context pack withholds the answer.

In **Project Passport**, preview blockers, check work records and review a
checkpoint draft before saving. **Verify task** performs the deeper check.
Stopping it discards even a late pass. Preview and verification never grant
permission to act. Copy and download recheck the local revision; including
commit IDs in the exported handoff is optional.

- CLI: use `resume --preview`, then `resume --review` and finally `resume "task"`
  with the same project and database. Preview and review always return exit 2.
- MCP: authorized single-project clients can request preview or review through
  `brain_operational_readiness`. Profiles and privacy ceilings still apply.
- Automatic parsing uses available local grammars or a fallback without
  downloading a grammar. Dashboard and video dependencies have been updated.

[Operator guide](https://github.com/sulabhdubey/rta-smriti-brain/blob/v1.1.0-alpha.15/docs/VERIFIED_OPERATIONAL_CONTINUITY.md)

## Upgrade and limits

Back up your runtime, configuration and databases before upgrading. Check the
release checksums and provenance. Keep schema 12, refresh your MCP host, then
review project bindings before resuming. For rollback, preserve newer data;
do not restore an old database over subsequent work.

The trusted lifecycle supervisor and governed federation remain available.
No new background service or automatic acceptance of work is introduced.
Selected context may reach the configured model provider. Native Claude
capture/recall and cross-host handoff remain unverified. The fictional demo
and automated tests do not establish production readiness.

Verify the three native binaries, wheel and three CycloneDX SBOMs against
`SHA256SUMS.txt` and the build attestations. Provenance is not Windows
vendor signing or macOS notarization.

Rta-Smriti Brain was conceived, researched, and product-directed by Sulabh Dubey;
built with Codex (OpenAI), under maintainer review. This is not an OpenAI product or endorsement.
