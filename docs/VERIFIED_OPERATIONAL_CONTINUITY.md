# Verified Operational Continuity

A project can be searchable while its next step is unsafe. For example, an export
can exist in an accepted folder while the person reviewing it has not approved it.

## Recover a decision

From v1.1.0-alpha.16, try a specific item or batch ID, then ask what failed
and which alternative is under review. Check the returned excerpt and revision.
A proposal is not an approval. If the result is insufficient, verify that the
source is indexed and permitted for this host. Do not raise the privacy ceiling
to force an answer. An MCP client cannot use a private checkpoint as a source
of shared decision text.

On re-ingestion, long paragraphs continue across chunks within the existing
80-chunk cap. Upgrading alone does not restore text missing from an older index.

## Start with a read

The preview, record review, revision target and verification budget options
below require v1.1.0-alpha.15 or later. They are not in the alpha.14 packages.
Check `rta-brain resume --help` before using them on an installed build.

Use the local CLI on an existing, indexed project. The examples use a fictional
project called Atlas. Substitute its database and canonical project root. Keep
terminal output private: it can contain local paths, decisions and source excerpts.

```powershell
$db = ".\private\atlas.sqlite"
rta-brain resume --preview --project atlas --db $db --root .\atlas --json
rta-brain resume --review --project atlas --db $db --root .\atlas --json
rta-brain resume "batch 4 accepted assets" --project atlas --db $db --root .\atlas --json
rta-brain reconcile --project atlas --db $db --ledger content/batch-4/accepted-assets.md --json
rta-brain operational-readiness --project atlas --db $db --json
```

- **Preview** checks the binding, locally known revision and checkpoint without
  walking the files or running a database integrity scan. **Review** also
  compares work records and shows up to 40 differences, local worker status,
  recorded CPU time where available, and database size. Both are read-only,
  return exit 2 even with no known blockers, and never authorize resumption.
  A draft is a proposal, not an approval. The corresponding MCP operation
  `brain_operational_readiness` takes `mode: "preview"` or `mode: "review"`;
  it omits local paths, draft text and individual work records.
- Saving a decision in Passport marks a reviewed checkpoint for reconsideration.
  New seals record decision order even when both writes occur in one second.
  For older seals, only strictly newer timestamps can establish that ordering.
  A draft carries prior reported evidence forward; it does not revalidate it.
- **Verify task** in Project Passport or `resume "task"` checks project binding, live source freshness, task evidence, the
  latest checkpoint, work state and truth diagnostics. Exit 0 means the **manual**
  checks passed; 2 means review the returned reasons; 1 is an error. A blocked
  result may contain historical context for investigation. It is not a go-ahead.
  Use `--deep` for a deliberate hash check; it bypasses the cache without writing it.
  SQLite verification is paced and defaults to a 15-second budget. Use
  `--budget-seconds 60` for a deliberate longer CLI check (maximum 120).
  File and Git operations may finish later; late results cannot pass.
  A timeout is not a clean bill of health. Check again after changes.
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

In Passport, **Stop check** asks the local server to cancel only the matching
task. SQLite work stops cooperatively. An in-progress file or Git operation may
finish first. A late result is discarded, even if the server had just finished.
The last task-check time belongs to this open Passport view. A pass is a
point-in-time observation, not a cached permission. Its banner expires after
30 seconds or when the tab becomes hidden. Check again after any change.

The size display uses SQLite page counts. Changes are relative to the first
reading in this view, not total physical disk use including the write log,
backups or captures. No automatic compaction or deletion is performed.

## Confirm the intended version

Search, context packs and resume compare the bound checkout to the **locally
recorded** tracking branch where configured. They never fetch, switch branches or
silently rebind. A new remote commit cannot be seen until you refresh Git refs
yourself. A match describes checkout identity, not index freshness or approval.
Without a tracking branch the default is local-only, not "latest release".

Set `--target` to a local release tag such as `v1.2.3`, a commit ID, or
`branch:main`. The equivalent field is `target` in MCP search and context packs.
Use `checkout` only when the question really is about this local working copy.
An explicit historical tag must match a local checkout; this is not time travel.
Search keeps visible historical hits for inspection, while a mismatch suppresses
actionable context. A revision-specific task check also rejects a dirty tree.
For a matched revision, search and context packs recheck the visible file hits
against their indexed text hashes (up to eight distinct files of 512,000 bytes
each). Changed, unreadable or over-budget evidence cannot qualify the answer.
This is not a full-tree scan or a check of unrelated memories. Public-only MCP
queries cannot verify private Git refs.

Before changing folders, use `resume --preview --root <candidate>` and inspect
`binding`. A matching lineage but different checkout returns a rebind plan, not
a write. Stop affected workers and close live MCP leases first. Only after human
review use `root-rebind <candidate> --backup <new-private-backup> --project atlas --db $db`.
Verify the new index and handoff before restarting selected workers. Keep the
verified backup and the previous checkout for rollback.

## Reconcile files with decisions

An indexed `accepted-assets.md` covers the adjacent `accepted/` folder and its
subfolders. For `content/<batch>/accepted-assets.md` the corresponding folder is
`assets/<batch>/accepted/`. Paths in rows are relative to the project root.

| Source | Path | Tech QA | Frame QA | Decision |
| --- | --- | --- | --- | --- |
| Clip A | assets/batch-4/accepted/clip-a.mp4 | pass | pass | accepted |
| Clip B | n/a | failed | pending | deferred |

An optional `SHA256` or `SHA-256` column binds a decision to the bytes that
were reviewed. Missing, malformed, changed or over-budget proofs stay unverified
(16 MiB per proof and 32 MiB per ledger review). Without checksums, matching
paths and QA declarations do not prove that the media contents are unchanged.
Correct the source ledger only when you have evidence, refresh its index, then
repeat the review. Saving a checkpoint does not resolve a discrepancy.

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
