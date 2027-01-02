# Changelog

## [1.1.0-alpha.16] - 2027-01-02

- Improve item and batch recall, decision paraphrases and current-source ranking.
- Keep long paragraph tails within the existing chunk limit on re-ingestion.
- Mask multiline checkpoint fields before MCP formatting and read continuations without a writer.
- Add a fictional recall fixture and test installed upgrades and rollback against alpha.15.

## [1.1.0-alpha.15] - 2026-12-30

- Compare local revision targets and check selected source hashes before using a matching index.
- Preview blockers, inspect work records and cancel bounded task verification in Project Passport.
- Recheck local handoffs before delivery, keep commit IDs opt-in and reopen checkpoint review after new decisions.
- Update dashboard and video dependencies and avoid implicit grammar downloads during automatic parsing.
- Pin installed upgrade, rollback and reupgrade tests to alpha.14. No new worker or database schema.

## [1.1.0-alpha.14] - 2026-12-12

- Check project freshness, evidence coverage and checkpoint integrity before resuming work.
- Reconcile local acceptance ledgers, recorded job outcomes and reviewed work items.
- Seal new checkpoints with versioned private handoffs and block stale automatic delivery.
- Rank operational sources and measure local recall. MCP relevance now uses visible evidence only.
- Upgrade, rollback and reupgrade checks use the pinned alpha.13 baseline.

## [1.1.0-alpha.13] - 2026-11-07

### Fixed

- The governed context compiler now carries recorded validator failures,
  expiry and explicitly registered conflicts from the truth ledger into
  candidate ranking and rendered evidence. Earlier output could omit those
  statuses while still supplying the original assertion text.
- Historical context reads use only validator definitions and results at the
  requested recorded boundary. Latest passing checks can clear earlier failures.
- Validation-derived context respects the strictest contributing privacy class;
  private validator names, paths and configuration are not emitted.

### Evidence and Limits

- Added a reproducible fictional truth-lifecycle demo and memory-trust FAQ.
- No schema migration, extra worker or model call is introduced. Checks are
  explicitly run; this is not automatic semantic revalidation of every decision.
- Native Claude capture/recall and cross-host handoff remain unverified.
- Installed upgrade, rollback and reupgrade use the pinned alpha.12 baseline.

## [1.1.0-alpha.12] - 2026-11-05

### Added

- Unified project-bound `agent-setup` preview/apply/status/stop/sync/removal for
  Codex and Claude Code, with separate capture and model-context consent.
- Future prompt/final-reply capture through the existing private spool and
  bounded, provenance-labelled recall. No additional persistent worker or schema.
- Regression coverage for consent, duplicate delivery, contention, correction
  ordering, owned configuration drift and unrelated host preference changes.

### Qualification

- A three-turn, two-session native Codex pilot recovered a corrected decision
  with its unverified status. Native Claude capture/recall and cross-host handoff
  remain unverified; a connection or synthetic hook test is not model-use proof.
- Upgrade, rollback and reupgrade use the pinned public alpha.11 baseline.
- Native package checks cover setup, the configured MCP entrypoint, synthetic
  capture/recall, duplicate suppression, revocation and removal. They exposed and
  repaired Python-only MCP arguments and versioned-name refusal in native setup.
- Host target policies compare the canonical home path consistently on macOS;
  only the existing trusted Apple root aliases are normalized.
- Dashboard sync controls wait for observed watcher status. Loading, unavailable
  and unverifiable states no longer offer an enabled start action.
- Selected context may reach the chosen host's model provider. Host subscriptions
  and API usage are not supplied or controlled by Rta-Smriti.

## [1.1.0-alpha.11] - 2026-10-26

- Added Explainable Change Impact through the dashboard, Project Passport,
  CLI and full MCP profile: bounded indexed relationship traces, graph/list
  selection, source evidence and a revision-checked reviewed Markdown handoff.
- Kept Impact query-only, with depth/node/excerpt bounds, a query deadline,
  conservative public/internal source eligibility and explicit no-match states.
  Indexed hints do not verify current files or prove breakage. No new worker,
  database service, model call or schema migration is introduced.
- Consolidated release filename/privacy hardening, corrected launch-video
  dependencies and added the nested toolchain audit to CI.
- Added native Impact evidence, bounds and no-match smoke checks. Installed
  upgrade, rollback and reupgrade now use the exact public alpha.10 baseline.
- Aligned README, installation and pilot guides, package metadata and website.
  Historical screenshots and video retain their original capture labels.

## [1.1.0-alpha.10] - 2026-10-24

- Added opt-in Cross-Agent Continuity for Codex and Claude Code SessionStart:
  selected checkpoints/decisions, independent project/host consent, reviewed
  enablement, bounded query-only recall, and revocation without a new daemon.
- Contained short-lived query workers on Windows and POSIX; refuse malformed,
  stale, foreign, rebound, or unauthorized inputs without private diagnostics.
- Corrected Windows Codex PowerShell invocation and allowed native host startup
  overhead without increasing the five-second query deadline.
- Preserved continuity session discovery while a transcript is being appended;
  private startup policies are not included in the release.
- Removed a shutdown-test race while retaining deterministic checkpoint coverage.
  Added frozen bridge success/refusal checks and pinned upgrade/rollback to alpha.9.
- Made idle and backoff waits responsive to managed stop requests without
  shortening indexing intervals; added bounded privacy-safe soak diagnostics.
- Reported SQLite interruption from a requested continuity stop as cancellation,
  while preserving transaction rollback and unrelated capture errors.
- Qualified native Windows delivery, correction, genuine resume, revocation, and
  interruption/shutdown cleanup without provider inference. No model-usefulness
  or native macOS/Linux host-activation claim follows from those checks.

## [1.1.0-alpha.9] - 2026-10-24

- Added Verified Source Lens: bounded indexed Python symbol lookup, file outlines,
  and revision-bound definition expansion through CLI and extended/full MCP.
- Kept source retrieval query-only, with explicit stale/private/unsafe refusals
  and no new workers, cloud calls, or schema changes.
- Repaired fresh POSIX brain-directory bootstrap without weakening existing
  private-directory checks or silently changing existing permissions.
- Updated Vite to patched 6.4.5 and pinned installed upgrade/rollback checks to
  alpha.8; added Source Lens checks to wheel and native smoke qualification.
- Aligned current installation guidance, pilot downloads, README, and website.

## [1.1.0-alpha.8] - 2026-10-12

- Add Project Passport: version-fenced checkpoints, bounded indexed activity,
  unverified operator decisions, and selective reviewed Markdown/JSON handoffs.
- Add a read-only Passport MCP profile and an isolated fictional demonstration.
- Bound aggregate dashboard health work and retain unknown/deferred results
  without misreporting them as healthy or losing the selected project identity.
- Reduce unchanged-session continuity work with bounded reverse-tail reads.
- Keep installed startup commands isolated from working-directory imports.
- Reconcile inspection with canonical checkout identity, and fail closed when
  native Git verification is unavailable instead of minting a replacement identity.
- Ignore completed writer tickets removed during validation while still rejecting
  malformed, replaced, or inaccessible queue entries.
- Wait for managed federation workers and native launchers to exit before control
  cleanup; preserve controls on a bounded stop timeout.
- Consolidate the existing reliability repairs without a new database schema,
  cloud service, model dependency, telemetry, or paid offering.

## [1.1.0-alpha.7] - 2026-10-04

- Filter filesystem events with the ingestion exclusion policy and batch directory
  changes without forcing unrelated files to be re-parsed.
- Pace repository indexing and continuity work with cooperative CPU targets;
  keep heartbeats responsive and cancel unfinished refreshes safely.
- Reuse root/identity/stat-bound session discovery hints with bounded revalidation,
  and preserve canonical-root checks at ingestion.
- Replace bytewise transcript-depth scanning with an equivalent structural scan.
- Back off quiet polling, failed refresh retries and empty capture spools.
- Reuse FTS row identifiers for deletion and revisit only changed calls or new
  symbol targets during incremental graph resolution. No schema change.
- Preserve alpha.6's reliability repairs; update source, installation, website,
  and artifact metadata together without altering historical releases.

## [1.1.0-alpha.6] - 2026-10-03

- Make selective bundle imports transactional without copying the entire brain,
  preserving concurrent writer commits and rolling back interrupted imports.
- Preserve caller-owned transactions when importing a selective bundle.
- Reject portability outputs that overlap source databases, SQLite sidecars,
  or authentication files, and require distinct private/public key paths.
- Update the hash-locked release/build dependency urllib3 to 2.8.0 to address
  its chunked-response and HTTPS-proxy security advisories.
- Keep empty graph messages clear of the project icon and distinguish collapsed
  groups from views without matching evidence.

## [1.1.0-alpha.5] - 2026-09-29

- Added a guided first-project flow with optional capture, an intentional
  unverified decision, and read-only recovery proof.
- Kept dashboard recovery reads separate from write-capable maintenance.
- Added an allowlisted Windows pilot bundle with a synthetic Atlas project,
  guide, source identity, and checksums; no private brains or transcripts.
- Fixed watcher refresh retries after a transient failure without requiring
  another filesystem event; made watcher startup regression timing explicit.
- Consolidated accumulated reliability work since alpha.4. This remains an
  unsigned early-adopter prerelease, not a production-support or adoption claim.

## [1.1.0-alpha.4] - 2026-09-09

- Made multi-project console startup progressive and independently verifiable,
  with bounded repository and database health checks instead of one blocking
  aggregate scan.
- Prevented stale project-detail, graph, capture, continuation, lifecycle, and
  file responses from appearing after an operator switches brains.
- Bounded project-detail request scheduling and added a short server admission
  wait so normal dashboard bursts do not fail with connection resets while
  worker concurrency remains capped.
- Corrected continuity readiness so a running worker with no matching Codex
  session reports `unbound` or `awaiting first session`, not ready.
- Added fail-closed SQLite integrity verification, cache evidence, root-binding
  repair, and trusted isolated detached-worker startup across supported hosts.
- Expanded backend and rendered operator regressions for large brain registries,
  partial failure, stale responses, request cancellation, and recovery states.

This maintenance prerelease retains the v1.1B capability boundary. Federation
remains optional and disabled by default.

## [1.1.0-alpha.3] - 2026-09-08

- Repaired backup-gated upgrades when a capture-schema index is missing from an
  otherwise supported older or current brain database.
- Required capture-schema repair and validation to complete inside the same
  supervised migration transaction before the runtime records the current
  schema version.
- Added regression coverage for current-schema repair and older-schema upgrade
  recovery without weakening fail-closed migration authorization.
- Moved independent coverage into the README opening viewport and added the
  CodexWorkshop analysis beside The Next New Thing on the launch website.

This maintenance prerelease retains the v1.1B capability boundary. It does not
add a new product wave or change federation defaults.

## [1.1.0-alpha.2] - 2026-09-08

- Added optional end-to-end encrypted federation between independent local project brains.
- Added passphrase-protected device identities, explicit protection scopes, capability grants, revocation, re-admission, and epoch-key rotation.
- Added deterministic offline reconciliation that preserves provenance, temporal history, contradiction, and explicit human decisions.
- Added tamper, replay, revoked-author, missing-parent, and malformed-input quarantine with governed promotion and rejection receipts.
- Added signed encrypted invitations and review bundles with audience, privacy-ceiling, evidence-inclusion, exclusion, and integrity manifests.
- Added bounded content-addressed filesystem and HTTP relay transports, managed sync, health axes, repair, and sustained recovery qualification.
- Added preview-first CLI, capability-gated MCP, lifecycle, and operator-console federation surfaces.
- Preserved POSIX virtual-environment interpreters when managed workers and host
  launchers start child processes, preventing optional runtime dependencies from
  being lost through symlink resolution.
- Expanded installed-package qualification to prove `1.1.0a1` install,
  `1.1.0a2` upgrade, rollback, re-upgrade, and uninstall.

Federation remains disabled by default. Relays receive opaque envelopes, not
project plaintext, and cannot become the source of truth. Revocation cannot
erase plaintext a peer legitimately received before access was removed.

## [1.1.0-alpha] - 2026-09-05

- Added a Trusted Lifecycle Supervisor with separate database, repository, capture, continuation, MCP, and federation health axes.
- Added preview-confirmed lifecycle apply, verify, repair, stop, and remove flows with execution-context binding, migration safeguards, interruption journals, and recovery receipts.
- Unified continuation readiness across lifecycle, operational, SDK, MCP, and operator surfaces.
- Added collision-safe MCP host configuration profiles for Codex, Claude Code, Cursor, Zed, OpenCode, and Gemini CLI, with nonce-bound fresh-session proof primitives.
- Added snapshot-bound progressive retrieval and bounded provenance references that reject changed evidence under an older handle.
- Added digest-sealed JSON and Markdown lifecycle review bundles with privacy ceilings, redaction manifests, and non-authoritative summary labels.
- Hardened background ownership so live-but-unverifiable workers are not cleared, signaled, or duplicated automatically.

Qualification and publication evidence is recorded in the release verification
ledger. Recipe availability is not reported as live host verification.

## [1.0.4-alpha] - 2026-08-27

- Isolated installed CLI and MCP module launchers from stale checkout packages in the current working directory.
- Added hostile-working-directory upgrade coverage from `v1.0.3-alpha` to `v1.0.4-alpha` without changing source-script or native-binary behavior.
- Requalified the exact tag across source, clean installation, native artifacts, rendered operator UX, privacy, security, and hosted cross-platform CI.

## [1.0.3-alpha] - 2026-08-27

- Replaced unauthorized empty-brain rendering with explicit managed-console recovery.
- Added actionable, non-mutating newer-schema diagnostics and safe cross-platform upgrade guidance.
- Added packaged browser and migration regressions for both real-world maintenance failures.

## [1.0.2-alpha] - 2026-08-26

- Replaced visible Windows login startup batch files with hidden, direct process creation and safe legacy migration.
- Unified continuity with the shared terminal-independent worker launcher.
- Bundled Watchdog by default and added adaptive large-repository polling fallback delays.
- Made Windows ACL hardening idempotent for already-correct owners without weakening fail-closed foreign-owner checks.
- Preserved existing retrieval-provider settings during repeated onboarding; provider migrations now require an explicit CLI option.
- Corrected the active-project secondary text contrast to WCAG AA.

## [1.0.1-alpha] - 2026-08-26

- Closed a dashboard status race so direct operator feedback is not overwritten by delayed background refreshes.
- Closed temporal-truth database state before sending HTTP responses, preventing follow-up requests from overlapping cleanup on slower runners.
- Requalified the v1 operator, packaging, privacy, and cross-platform release surfaces from the corrected source.

This patch preserves the v1 data model, Project Reality features, and local-first
trust boundaries. Existing `v1.0.0-alpha` tags and artifacts remain immutable.


## [1.0.0-alpha] - 2026-08-25

- Added a bounded deterministic Project Cognition projection that reconciles indexed sources, bitemporal claims, observations, structured work state, decisions, and local media evidence.
- Added Project Reality readiness, digital-twin conflicts, knowledge coverage, decision debt, change-impact hints, and explicit truncation/omission accounting.
- Added a governed local multimodal evidence lifecycle with stable descriptor checks, source/derivation separation, operator verification, redaction, retention, deletion, and metadata-only export.
- Added a stable local Python SDK and aligned CLI, loopback-console, and read-only MCP cognition interfaces.
- Added synthetic cognition quality gates and rendered operator coverage while preserving the boundary that Rta-Smriti prepares evidence and continuity but does not execute project work.

The formal prerelease is published from its exact annotated tag after hosted
CI, tagged native builds, checksum and SBOM verification, privacy checks, and
anonymous download acceptance.

## [0.9.1-alpha] - 2026-08-24

- Added progressive authenticated dashboard bootstrap so useful project state renders before deep repository and continuity checks complete.
- Isolated all project-scoped asynchronous responses so delayed graph, file, capture, retrieval, governance, and truth results cannot leak across project switches.
- Added bounded API timeouts and explicit checking, stopped, and not-configured lifecycle states.
- Made multi-project MCP gateway schemas require an explicit project while preserving project-bound single-brain defaults.
- Added rendered adversarial regressions for progressive loading, delayed registry refresh, file-preview isolation, and capture-state isolation.

## [0.9.0-alpha] - 2026-08-23

- Added opt-in universal passive capture with versioned vendor adapters, bounded private spools, deterministic normalization, and one managed daemon per brain.
- Added append-only hash-chained capture events, causal replay, interruption diagnostics, policy-bound retention, deletion receipts, and encrypted forensic payload grants.
- Hardened interactive retention with preview-bound confirmation, made the multi-project MCP gateway strictly read-only, and closed expired-content, transcript-routing, checkpoint-authority, database-sidecar, adapter final-component, replay/deletion race, source-removal authorization, root-path redaction, provider-credential redaction, diagnostic resource-bound, cross-project status-isolation, stale-enrollment, MCP lifecycle-metadata exposure, daemon PID-reuse, privacy-filtered replay-chain, export-integrity, and paginated-anchor gaps.
- Split continuity process control from ordinary MCP memory-write permission, made lifecycle control responses path-free, and fail closed when a live worker's process identity cannot be verified.
- Added preview-first reversible adapter management, capability-separated CLI/MCP surfaces, and a local capture operator console.
- Added fail-closed source binding, queue backpressure, crash recovery, integrity verification, redaction, and explicit untrusted-evidence boundaries for agent-facing context.

## [0.8.0-alpha] - Unreleased

- Added governed context compilation for named agent profiles, immutable task contracts, bounded candidate selection, and privacy-scoped envelopes.
- Added durable authorization, explanation, outcome, comparison, and revocation receipts without exposing capability secrets.
- Added context compiler workflows across CLI, MCP, and the local operator console.
- Reused one fail-closed repository inspection across brain databases bound to the same canonical root, eliminating repeated health-scan Git subprocess amplification.
- Hardened release privacy scanning for non-Git roots, links, nested or renamed ZIP containers, unsafe archive paths, aggregate work limits, and stable in-memory archive inspection.
- Fail-closed governed MCP compilation now requires an exact process-scoped contract ID and digest; stored context chunks, dashboard result bindings, Git-status uncertainty, Windows archive paths, trusted Git resolution, immutable baselines, and extended UNC privacy detection have dedicated regression coverage.

## [0.7.0-alpha] - Unreleased foundation

- Added an append-only event-sourced bitemporal truth kernel with claim history, evidence links, contradictions, validators, abstentions, and as-of/commit-time queries.
- Added canonical project-brain integrity enforcement across root identity, checkout identity, readiness, MCP startup, and dashboard discovery.

## [0.6.0-alpha] - 2026-08-21

- Added bounded Codex `turn_context` rebinding so a task started elsewhere can be captured after it enters the canonical project, without importing the earlier foreign transcript.
- Added an MCP doctor that probes the exact generated stdio command through initialize, tools/list, and ping before host registration.
- Added AES-256-GCM encrypted portable snapshots with scrypt passphrase derivation, optional Ed25519 sender signatures, authenticated verification, and atomic restore to a new brain.
- Added append-only benchmark history, latest-versus-previous metric deltas, and historical Markdown reporting.
- Replaced regex-derived Tree-sitter call edges with language-aware syntax-tree call extraction for Python, JavaScript, TypeScript, TSX, Go, Rust, and Java.
- Added workspace member health, degraded partial search, member removal, workspace deletion, and a read-only MCP health tool.
- Added dashboard operator workflows for MCP probing, workspace health/member management, and encrypted snapshot key generation, create, verify, and restore.
- Moved common Tree-sitter grammars and Ed25519 support into the standard package and native binary contract.
- Added metadata-only oversized-source isolation with explicit `fresh_with_warnings` semantics and a compatible strict-block policy.
- Added opt-in discovery and bounded native JSON-RPC for supported local language servers, with project-local executable rejection and conservative parser fallback.
- Added opt-in loopback-only Ollama continuity compaction with redaction, request/response bounds, append-only provenance, and unverified derived-state labeling.
- Added release regressions proving that completed ingestion warms every eligible SHA-256 cache entry before a deep verification.

All notable changes are documented here. The project follows semantic versioning while APIs remain alpha.

## [0.5.0-alpha] - 2026-08-20

- Added append-only Codex session events, resumable transcript cursors, structured work-state reconciliation, and operational readiness.
- Added a managed continuity daemon with canonical-project session binding, partial-write recovery, payload redaction/bounds, heartbeat validation, and conservative automatic checkpoints.
- Added dashboard and MCP lifecycle controls plus one fail-closed multi-project MCP gateway.
- Added optional Ed25519 public-key snapshot signatures and cross-platform snapshot key generation while keeping HMAC snapshots compatible.
- Added shareable Markdown output for the public benchmark.
- Added continuity binding diagnostics that explain when recent Codex sessions exist outside the canonical project root without exposing foreign paths.

## [0.4.0-alpha] - 2026-08-16

- Added foreground and managed-background incremental repository sync with optional filesystem events, portable polling fallback, lifecycle status, heartbeat, and a persistent stat-keyed SHA-256 cache.
- Made repository refresh transactional so parser or indexing failures cannot leave a partial new snapshot visible.
- Added bounded concurrent MCP request scheduling so control traffic remains responsive while mutations preserve causal order.
- Expanded optional Tree-sitter extraction for Python, TypeScript, Go, Rust, and Java symbols and imports.
- Added optional hybrid FTS and local-vector retrieval with dependency-free hash embeddings and a lazy Sentence Transformers adapter.
- Added a parser registry with deterministic regex, optional Tree-sitter, explicit LSP command, and Python entry-point adapters.
- Added per-project ingestion policies for parser choice, retrieval provider, semantic weight, and source-file size caps up to 16 MB.
- Added authenticated loopback settings APIs and dashboard controls with explicit blocked-file and optional-dependency warnings.
- Added canonical-root protection, Git checkout diagnostics, structured continuation checkpoints, claim provenance, compact freshness output, and generated-artifact exclusions.
- Added a one-click new-task prompt to the dashboard and MCP/CLI continuation tools.
- Made the recommended bootstrap dependency-free hybrid retrieval with deterministic hash embeddings; lexical-only mode remains selectable.
- Fixed bootstrap ordering so generated agent bridge files are included in the initial index and a new brain starts fresh.

## [0.3.0-alpha] - 2026-08-15

- Added multi-project React operator console and radial semantic graph.
- Added file explorer, Canvas, typed Bases, context-pack receipts, memory ledger, freshness, and bootstrap flow.
- Added agent-neutral targets and stdio MCP integration.
- Added launch site, privacy-safe Atlas demo, Product Hunt assets, social preview, and editable Remotion demo video.
- Added per-launch dashboard capability authentication, bounded HTTP workers, strict MCP frame validation, and hard-link rejection.
- Added explicit untrusted-evidence boundaries to every generated context pack.
- Made context-pack receipts session-only and expanded path masking across display and bootstrap surfaces.
- Split GitHub Pages build and deployment privileges, pinned actions by commit, and added deterministic plus Gitleaks privacy gates.
