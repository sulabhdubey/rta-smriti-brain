# Rta-Smriti Brain v1.1.0-alpha.16

**Alpha prerelease.** More precise project recall. Python package `1.1.0a16`.
Previous public release: v1.1.0-alpha.15.

## Find a decision without remembering the exact wording

A workshop rejected a part for glare. The team suggested a replacement,
but nobody approved it. Asking "Which item was declined and what alternative
is pending?" should recover the decision, not turn the suggestion into approval.

- Search prioritizes exact item IDs, matching batches and current records.
  Selected paraphrases can find the same evidence. This is a bounded vocabulary,
  not a general language model.
- Long paragraphs continue into later chunks on ingestion, up to 80 per document.
  Excerpts favor the part that matched the question.
- The MCP server filters a bounded set of candidates before applying the visible
  limit. It masks private checkpoint fields, including continued lines, and
  uses a read-only connection for continuation prompts.

[Recovery guide](https://github.com/sulabhdubey/rta-smriti-brain/blob/v1.1.0-alpha.16/docs/VERIFIED_OPERATIONAL_CONTINUITY.md)

## Upgrade and limits

Back up the runtime, configuration and databases. Verify the checksums and
attestations, install the package for your platform and restart the MCP host.
Schema 12 is unchanged. Previously truncated files need re-ingestion to recover
the missing text. No new background service or automatic reindex is enabled.
For rollback, retain newer project data rather than restoring an old database.

The trusted lifecycle supervisor and governed federation remain available.
Selected context may reach your configured model provider. Native Claude
capture/recall and cross-host handoff remain unverified. The ten-question
fictional recall fixture is a regression test, not an accuracy guarantee.

Verify the three native binaries, universal wheel and three CycloneDX SBOMs
against `SHA256SUMS.txt` and the build attestations. Build provenance is
not Windows vendor signing or macOS notarization.

Rta-Smriti Brain was conceived, researched, and product-directed by Sulabh Dubey;
built with Codex (OpenAI), under maintainer review. This is not an OpenAI product or endorsement.
