# Rta-Smriti Brain v1.1.0-alpha.14

**Alpha prerelease.** Verified Operational Continuity. Python package `1.1.0a14`.
Previous public release: v1.1.0-alpha.13.

## Before you resume

Use `rta-brain resume` with a task, project and database. It checks the live
source index, current checkpoint and recorded work state before returning a
context pack. A blocked result explains what needs review. A file in an
accepted folder is not approval, and a matching checksum is not visual QA.

- `reconcile` compares supported acceptance ledgers and file inventories.
- `transition` records local observations, scope and provenance. Job output
  and browser settings require explicit evidence, not background monitoring.
  An optional trusted local ffprobe can verify MP4 dimensions.
- New checkpoints include versioned private handoffs. `handoff verify` and
  `handoff recover` inspect them without overwriting current work.
- `recall-eval` checks source ranks and abstention locally. MCP search
  assesses relevance after privacy filtering.

[Operator guide](https://github.com/sulabhdubey/rta-smriti-brain/blob/v1.1.0-alpha.14/docs/VERIFIED_OPERATIONAL_CONTINUITY.md)

## Upgrade and limits

Back up the database, settings and runtime first. Schema version 12 is retained.
New saves add a private handoff table; older checkpoints are not retroactively
sealed. Review stale or automatic evidence and save a new operator checkpoint.
Keep a separate backup. Roll back the runtime without replacing newer data.
Refresh MCP after upgrading. No new persistent worker is required.

The trusted lifecycle supervisor still manages background services. Project
Passport, Verified Source Lens, Explainable Change Impact and governed federation
remain available.
Native Claude capture/recall and cross-host handoff remain unverified.
Selected context can reach the host's model provider. Existing demonstrations
retain their original evidence boundaries. No private databases or settings
are included.

Verify the three native binaries, wheel and three CycloneDX SBOMs against
`SHA256SUMS.txt` and the build attestations. Provenance is not Windows
vendor signing or macOS notarization.

Rta-Smriti Brain was conceived, researched, and product-directed by Sulabh Dubey;
built with Codex (OpenAI), under maintainer review. This is not an OpenAI product or endorsement.
