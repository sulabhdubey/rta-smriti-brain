# Verified Operational Continuity

A project can be searchable while its next step is unsafe. For example, an export
can exist in an accepted folder while the person reviewing it has not approved it.

## Start with a read

Use the local CLI on an existing, indexed project. The examples use a fictional
project called Atlas. Substitute its database and canonical project root. Keep
terminal output private: it can contain local paths, decisions and source excerpts.

```powershell
$db = ".\private\atlas.sqlite"
rta-brain resume "batch 4 accepted assets" --project atlas --db $db --root .\atlas --json
rta-brain reconcile --project atlas --db $db --ledger content/batch-4/accepted-assets.md --json
rta-brain operational-readiness --project atlas --db $db --json
```

- `resume` checks project binding, live source freshness, task evidence, the
  latest checkpoint, work state and truth diagnostics. Exit 0 means the **manual**
  checks passed; 2 means review the returned reasons; 1 is an error. A blocked
  result may contain historical context for investigation. It is not a go-ahead.
  Use `--deep` for a deliberate hash check; it bypasses the cache without writing it.
- `reconcile` reports all registered work items plus the indexed acceptance ledgers.
  `--ledger` narrows ledger discovery, not registered work items. Inspect
  `coverage.complete` and `conflict_count`, not just command success. This is
  not a scan of every folder or a guarantee of complete capture.
- `operational-readiness` distinguishes database health, manual readiness and
  automatic capture. A missing, unsealed, corrupt or stale checkpoint needs review.
  A checkpoint older than seven days, more than five minutes in the future, behind
  an indexed source or bound to another manifest cannot certify the current work.
  Automatic captures are historical evidence until reviewed by an operator.
  Recheck new and changed files and refresh the index before replacing a checkpoint.
- An enabled host bridge with selected checkpoint fields withholds a stale or
  conflicted checkpoint. The bridge is not a live full-tree scan. It does not
  grant access, start watchers, change consent, or authorize sending private
  content. When context is sent to an AI host, its provider may receive it.

## Reconcile files with decisions

An indexed `accepted-assets.md` covers the adjacent `accepted/` folder and its
subfolders. For `content/<batch>/accepted-assets.md` the corresponding folder is
`assets/<batch>/accepted/`. Paths in rows are relative to the project root.

| Source | Path | Tech QA | Frame QA | Decision |
| --- | --- | --- | --- | --- |
| Clip A | assets/batch-4/accepted/clip-a.mp4 | pass | pass | accepted |
| Clip B | n/a | failed | pending | deferred |

The older `Asset / Technical check / Acceptance decision` layout is also recognized.
Dimensions alone are not a QA verdict. An unlisted file, a missing approved file,
duplicate entry, absent QA or mismatched folder blocks continuation. A changed
ledger calls for reindexing. A malformed or unreadable ledger, a missing declared
scope, unsupported links and exceeded budgets do not count as clean coverage.
No ledger, QA decision, media or folder is modified. Investigate discrepancies:
verify the actual asset and review record, then have the responsible reviewer
correct the ledger or disposition. A checkpoint cannot override a discrepancy.

The bounded check considers up to 16 ledgers, 512 KiB per ledger, 2,048 combined
rows and directory entries, eight directory levels and 512 registered items.
Projects without a ledger use registered work items only. Files outside the
conventions and undeclared external activity cannot be inferred.

## Register meaningful changes

After reviewing an old or missing checkpoint, save a fresh operator checkpoint
with the actual objective, evidence, gaps, next action and what must not be repeated.
Use `--expected-version` to avoid overwriting intervening work.

```powershell
rta-brain checkpoint --project atlas --db $db --objective "Review export" --verified-evidence "Source and ledger compared" --remaining-gaps "Frame review pending" --next-action "Inspect output" --prohibited-repetition "Do not restart the completed render"
rta-brain work-item clip-a --project atlas --db $db --local-path assets/batch-4/accepted/clip-a.mp4 --attempt-count 2 --decision pending --qa-state pending --next-action "Review frames"

$change = @{
  session = "review-4"; cursor = "01"; subject = "clip-a"; scope = "preview"
  actor = "local-reviewer"; kind = "job"; state = "running"
  observed_at = [DateTimeOffset]::UtcNow.ToString("o")
}
$change | ConvertTo-Json -Compress | rta-brain transition --project atlas --db $db --json
```

Send one small JSON object via stdin (16 KiB maximum). Use non-sensitive identifiers.
A new observation needs a new cursor and actual observation time with time zone.
Replaying the same session, cursor and payload is idempotent. Conflicting reuse
and out-of-order observations are rejected. The current state is keyed by kind,
scope and subject. A job is not cleared by a render observation in a different scope.

| Kind | States | Evidence and limits |
| --- | --- | --- |
| job, export | queued, running, completed, failed, cancelled | Completion requires a project-relative `path` and lowercase `sha256`. Rechecked against bytes. |
| render | same as job | For completion also supply `expected` with integer `width` and `height` and pass `--ffprobe` with a trusted absolute path outside the project. The selected MP4 bytes go through a pipe with a five-second timeout. Neither a hash nor dimensions prove playback or visual QA. |
| browser | observed, closed | Compare separately obtained `expected` and `observed` maps. A mismatch, absent proof or observation older than 15 minutes blocks. Only digests of setting maps are stored. The caller must read the effective settings; this is not browser monitoring. |
| tool | running, succeeded, failed | A success needs an integer `exit_code` of zero. Attach path and digest for an independently checkable output. |
| approval | pending, approved, denied, revoked | Records an attestation by actor and scope, not a signed identity or permission to act. |
| decision | pending, accepted, rejected, superseded | Keep the reasons in reviewed evidence. Raw chat cannot grant authority. |
| blocker | open, resolved | An open blocker prevents continuation. |

Browser keys: `ratio`, `width`, `height`, `fps`, `format`, `quality`, `mode`,
`duration` and `resolution`. Never submit cookies, URLs, credentials, conversation
text or screenshots. Observations are supplied locally, not inferred from
browser tabs, jobs, transcripts or shell history. A failed or missing observation
cannot prove an external system is healthy. Artifact checks are capped at 16 MiB
per file and 32 MiB per reconciliation. No external executable runs during reads.

A transition requires a current reviewed operator checkpoint. It records the event,
current work state and sealed checkpoint in one database transaction. A receipt
with `evidence_conflict` records the failure, not a successful verification.
Changed `work-item` records also advance an eligible checkpoint. With no trustworthy
baseline they remain blocked pending a reviewed checkpoint. Raw events do not
create approval; important uncheckpointed events require review. Close or interrupt
a manual session by saving a checkpoint. Existing opt-in continuity capture also
seals its terminal, inactivity and shutdown saves; a hard crash cannot record
work that was never submitted.

## Recover without overwriting

```powershell
rta-brain handoff verify --project atlas --db $db --version 2
rta-brain handoff recover --project atlas --db $db --version 2 --digest $previouslySavedDigest
```

New checkpoint writes create an append-only SQLite handoff in the private database,
not a public file. Keep the returned SHA-256 separately for independent comparison.
The snapshot includes the checkpoint, capture and session positions, manifest,
prior digest and a bounded work-state projection (up to 256 KiB of source rows).
Over-budget snapshots cannot establish readiness. Verification compares the record,
checkpoint and previous link. Recovery returns the requested evidence; it does not
restore over newer work. A digest is not a signature, a database backup, or protection
against an administrator replacing the whole database. Old checkpoints are not
silently certified. Back up databases before adopting a new build.

## Measure recall

```powershell
'[{"query":"batch 4 accepted assets","path":"content/batch-4/accepted-assets.md"},{"query":"absentKey451","abstain":true}]' |
  rta-brain recall-eval --project atlas --db $db --limit 5 --json
```

Supply 1-32 local cases, each with one expected indexed path or `abstain: true`.
The evaluator returns ranks, counts and failed case numbers, not queries or text.
It writes no recall log. Top-k is 1-10. A successful local result is not evidence
that MCP can disclose it. MCP scores relevance after applying its privacy ceiling.
Operational queries favor matching ledgers, QA documents, checkpoints and handoffs;
a filename is a routing hint, not an authority grant.
