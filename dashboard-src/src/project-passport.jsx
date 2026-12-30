import React, { useEffect, useRef, useState } from "react";
import { ArrowRight, BookOpen, Check, Clipboard, Download, FileClock, RefreshCw, Save, ShieldCheck, Square } from "lucide-react";
import "./project-passport.css";
import ImpactExplorer from "./impact-explorer.jsx";

const fields = [["objective", "Objective"], ["next_action", "Next action"], ["verified_evidence", "Reported evidence"], ["remaining_gaps", "Open questions"], ["prohibited_repetition", "Avoid repeating"]];
const emptySelection = () => ({ label: "Project", checkpoint_fields: [], decision_ids: [], include_changes: false });
const date = value => value ? new Date(value).toLocaleString() : "Not recorded";

export default function ProjectPassport({ project, api, onSetup, onDirtyChange }) {
  const [data, setData] = useState(null);
  const [review, setReview] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [lastChecked, setLastChecked] = useState(null);
  const activeCheck = useRef(null);
  const [target, setTarget] = useState("");
  const [task, setTask] = useState("");
  const [tab, setTab] = useState("Resume");
  const [form, setForm] = useState({});
  const [dirty, setDirty] = useState(false);
  const [checkpointVersion, setCheckpointVersion] = useState(0);
  const [decision, setDecision] = useState("");
  const [selection, setSelection] = useState(emptySelection);
  const [includeRevision, setIncludeRevision] = useState(false);
  const [preview, setPreview] = useState(null);
  const [reviewed, setReviewed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const mounted = useRef(false);
  const inFlight = useRef(false);
  const initialSize = useRef(null);
  const identity = { project: project?.project, db_path: project?.db_path };
  const request = (endpoint, body = {}) => api(endpoint, { method: "POST", body: JSON.stringify({ ...identity, ...body }) });
  const invalidate = () => { setPreview(null); setReviewed(false); setMessage(""); };
  function stopCheck() {
    const current = activeCheck.current;
    if (!current || current.stopped) return;
    current.stopped = true;
    if (mounted.current) setMessage("Stopping check...");
    request("/api/recovery", { mode: "cancel", request_id: current.id }).catch(() => {
      if (mounted.current && current === activeCheck.current) setMessage("Stop not confirmed. Discarding the result.");
    });
  }
  async function checkRecovery(mode, version = checkpointVersion) {
    setReview(null);
    const check = mode === "verify" ? { id: crypto.randomUUID().replaceAll("-", ""), stopped: false } : null;
    activeCheck.current = check;
    setVerifying(Boolean(check));
    let result;
    try {
      result = await request("/api/recovery", { mode, expected_version: version, target: target.trim() || null,
        task: check ? task.trim() : undefined, request_id: check?.id });
    } finally {
      activeCheck.current = null;
      if (mounted.current) {
        setVerifying(false);
        if (check?.stopped) setMessage("Check discarded. Verify again before resuming.");
      }
    }
    if (check?.stopped) return;
    if (!mounted.current) return;
    if (result.checkpoint_version != null && version !== result.checkpoint_version) {
      throw new Error("A different checkpoint is now active. Refresh Passport before reviewing it.");
    }
    if (initialSize.current == null && result.database_bytes != null) initialSize.current = result.database_bytes;
    if (check && !result.reasons.includes("verification_timeout")) setLastChecked(Date.now());
    setReview({ ...result, mode, checked: Date.now() });
  }
  async function refresh(preserveDraft = false, mode = "preview") {
    setReview(null);
    const result = await request("/api/passport");
    if (!mounted.current) return;
    setData(result);
    if (!preserveDraft) {
      setForm(Object.fromEntries(fields.map(([key]) => [key, result.checkpoint?.[key] || ""])));
      setDirty(false);
      setCheckpointVersion(result.checkpoint?.version || 0);
    }
    setSelection(emptySelection()); setIncludeRevision(false); invalidate();
    await checkRecovery(mode, result.checkpoint?.version || 0);
  }
  async function run(operation) {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true); setError(""); setMessage("");
    try { await operation(); }
    catch (failure) { if (mounted.current) setError(failure.code === "authorization_required" ? "Authorization expired. Open the private console URL from the launcher in a new tab. Do not share that URL." : failure.message || "Operation failed. Try again."); }
    finally { if (mounted.current) { inFlight.current = false; setBusy(false); } }
  }
  useEffect(() => {
    mounted.current = true;
    if (project) run(refresh);
    return () => { mounted.current = false; stopCheck(); };
  }, []);
  useEffect(() => {
    if (!review?.safe_to_resume) return;
    const expire = () => setReview(value => value === review ? null : value);
    const timer = window.setTimeout(expire, 30000);
    document.addEventListener("visibilitychange", expire);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", expire);
    };
  }, [review]);
  useEffect(() => {
    const unsaved = dirty || Boolean(decision.trim());
    onDirtyChange?.(unsaved);
    const guard = event => { if (unsaved) { event.preventDefault(); event.returnValue = ""; } };
    window.addEventListener("beforeunload", guard);
    return () => window.removeEventListener("beforeunload", guard);
  }, [dirty, decision]);
  function changeSelection(patch) { setSelection(value => ({ ...value, ...patch })); invalidate(); }
  function toggle(key, value) { changeSelection({ [key]: selection[key].includes(value) ? selection[key].filter(item => item !== value) : [...selection[key], value] }); }
  async function buildPreview(stamp) {
    const result = await request("/api/passport", {
      action: "preview", revision: data.revision, selection, review_stamp: stamp,
      target: target.trim() || null, include_revision: includeRevision,
    });
    if (!result.review_stamp || (stamp && result.review_stamp !== stamp)) {
      throw new Error("Checkout could not be confirmed. Preview and review the handoff again.");
    }
    return result;
  }
  async function deliver(format) {
    if (!reviewed || !preview) return;
    let current;
    try { current = await buildPreview(preview.review_stamp); }
    catch (failure) { if (mounted.current) invalidate(); throw failure; }
    if (!mounted.current) return;
    if (current.sha256 !== preview.sha256 || current.markdown_sha256 !== preview.markdown_sha256) { invalidate(); throw new Error("Handoff changed. Preview and review it again."); }
    if (format === "copy") {
      await navigator.clipboard.writeText(preview.markdown);
      if (mounted.current) setMessage("Handoff copied. Nothing was sent to an assistant.");
      return;
    }
    const content = format === "json" ? preview.json : preview.markdown;
    const url = URL.createObjectURL(new Blob([content], { type: format === "json" ? "application/json;charset=utf-8" : "text/markdown;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url; link.download = `project-passport.${format === "json" ? "json" : "md"}`; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setMessage("Handoff downloaded. Nothing was sent to an assistant.");
  }
  const selectedCount = selection.checkpoint_fields.length + selection.decision_ids.length + Number(selection.include_changes);
  return <section className="projectPassport" aria-label="Project Passport" aria-busy={busy}>
    <header className="passportHeader">
      <div><span className="passportEyebrow"><BookOpen size={15} /> Rta-Smriti</span><h1>Project Passport</h1><p>{project?.project || "No project selected"}</p></div>
      <div className="passportHeaderActions"><span><ShieldCheck size={15} /> Local workspace</span><button aria-label="Refresh Passport" title="Refresh Passport" disabled={!project || busy} onClick={() => { if (!dirty || window.confirm("Discard unsaved checkpoint edits and refresh?")) run(refresh); }}><RefreshCw size={17} /></button></div>
    </header>
    <p className="passportNotice" role="status">{busy ? "Working..." : message || ""}</p>
    {error && <p className="passportError" role="alert">{error}</p>}
    {!project && <div className="passportEmpty"><h2>No project yet</h2><button onClick={onSetup}><ArrowRight size={16} /> Add a project</button></div>}
    {project && !data && !error && <p>Loading project evidence...</p>}
    {data && <>
      <div className="passportSummary"><span>Checkpoint <strong>{data.checkpoint ? `v${data.checkpoint.version}` : "Not saved"}</strong></span><span>Decisions <strong>{data.decisions_total}</strong></span><span>Last index <strong>{date(data.changes.indexed_at)}</strong></span></div>
      <div className="passportTabs" role="tablist" aria-label="Passport sections">{["Resume", "Changes", "Decisions", "Handoff"].map((name, index, tabs) => <button key={name} id={`passport-tab-${name}`} role="tab" tabIndex={tab === name ? 0 : -1} aria-selected={tab === name} aria-controls="passport-panel" onClick={() => setTab(name)} onKeyDown={event => {
        const next = event.key === "ArrowRight" ? (index + 1) % tabs.length : event.key === "ArrowLeft" ? (index + tabs.length - 1) % tabs.length : event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : null;
        if (next !== null) { event.preventDefault(); setTab(tabs[next]); document.getElementById(`passport-tab-${tabs[next]}`)?.focus(); }
      }}>{name}{name === "Handoff" && selectedCount > 0 ? ` (${selectedCount})` : ""}</button>)}</div>
      <div id="passport-panel" role="tabpanel" aria-labelledby={`passport-tab-${tab}`} className="passportPanel">
        {tab === "Resume" && <>
          <section className="passportRecovery" aria-label="Recovery check">
            <div className="passportSectionHeading">
              <h2>Can I resume?</h2>
              <span>{review ? { preview: "Preliminary check", review: "Records checked", verify: "Task check" }[review.mode] : busy ? "Checking..." : "Not checked"}</span>
            </div>
            <div className="recoveryControls">
              <label>Target revision<input disabled={busy} value={target} maxLength={128} placeholder="Tracking branch, if configured" onChange={e => { setTarget(e.target.value); setReview(null); invalidate(); }} /></label>
              <button disabled={busy} onClick={() => run(() => checkRecovery("review"))}><RefreshCw size={15} /> Check work records</button>
            </div>
            {review && <div aria-live="polite">
              {review.scope && <p className="recoveryScope">
                {review.scope.state === "local_only" ? "Local checkout only" : review.scope.state === "matched" ? "Revision matched" : "Check the project revision"}
                {review.scope.checkout && <span>Checkout <code>{review.scope.checkout}</code></span>}
                {review.scope.target && <span>Target <code>{review.scope.target}</code></span>}
                {review.database_bytes != null && <span>Database {(review.database_bytes / 1048576).toLocaleString(undefined, { maximumFractionDigits: 1 })} MiB</span>}
                {review.database_bytes != null && initialSize.current !== review.database_bytes && <span>{((review.database_bytes - initialSize.current) / 1024).toLocaleString(undefined, { signDisplay: "always" })} KiB since opening</span>}
              </p>}
              <p className={review.safe_to_resume === false ? "passportWarning" : "recoveryResult"}>
                <strong>{review.safe_to_resume ? `Task check passed at ${new Date(review.checked).toLocaleTimeString()}. ` : review.reasons.length ? "Review needed. " : "Not yet verified. "}</strong>
                {review.next_action || "Check the project binding and retry."}
              </p>
              {Boolean(review.reasons.length) && <ul tabIndex={0} aria-label="Outstanding checks">{review.reasons.map(reason => <li key={reason}>{reason.replaceAll("_", " ")}</li>)}</ul>}
              {Boolean(review.workers?.length) && <details><summary>Background activity</summary>
                <ul tabIndex={0} aria-label="Worker activity">{review.workers.map(row => <li key={row.purpose}>
                  {row.purpose}: {row.state}
                  {row.last_cycle_cpu_seconds != null && ` · ${row.last_cycle_cpu_seconds} CPU seconds last cycle`}
                  {row.queue_depth != null && ` · ${row.queue_depth} queued`}
                </li>)}</ul>
              </details>}
              {review.coverage && <p>{review.coverage.files} files in scope &middot; {review.coverage.accepted} accepted records &middot; {review.coverage.complete ? "Scope covered" : "Incomplete coverage"}</p>}
              {Boolean(review.items?.length) && <details open><summary>Items to review ({review.items.length + review.remaining})</summary>
                <ul tabIndex={0} aria-label="Record differences">{review.items.map((item, i) => <li key={i}><strong>{item.path || item.type.replaceAll("_", " ")}</strong><br />{item.action}</li>)}</ul>
                {review.remaining > 0 && <p>{review.remaining} more items outside this preview.</p>}
              </details>}
              {review.draft && !dirty && <button disabled={busy} onClick={() => {
                setForm(review.draft); setDirty(true); invalidate();
                setMessage("Draft only. Review the evidence before saving.");
              }}><FileClock size={16} /> Review draft</button>}
            </div>}
            <div className="recoveryControls">
              <label>Task to verify<input disabled={busy} value={task} maxLength={4000} onChange={e => { setTask(e.target.value); if (review?.mode === "verify") setReview(null); }} /></label>
              {verifying ? <button onClick={stopCheck}><Square size={16} /> Stop check</button> :
                <button disabled={busy || dirty || !task.trim()} onClick={() => run(() => checkRecovery("verify"))}><ShieldCheck size={16} /> Verify task</button>}
            </div>
            <p>Last task check in this session: {lastChecked ? date(lastChecked) : "None"}. Checks do not grant approval.</p>
          </section>
          <div className="passportSectionHeading"><h2>Where did I leave off?</h2><span>{data.checkpoint ? `Saved ${date(data.checkpoint.updated_at)} by ${data.checkpoint.source}` : "No checkpoint saved"}</span></div>
          <form onSubmit={event => { event.preventDefault(); run(async () => {
            await request("/api/checkpoint", { ...form, expected_version: checkpointVersion });
            if (!mounted.current) return;
            setDirty(false); invalidate();
            try { await refresh(false, "review"); }
            catch { throw new Error("Checkpoint saved, but the view could not refresh. Refresh Passport before editing again."); }
            if (mounted.current) setMessage("Checkpoint saved.");
          }); }}><fieldset disabled={busy} className="passportForm">
            {fields.map(([key, label]) => <label key={key}>{label}<textarea aria-label={label} value={form[key] || ""} required={key === "objective"} maxLength={20000} rows={key === "objective" ? 2 : 3} onChange={event => { setForm(value => ({ ...value, [key]: event.target.value })); if (review?.mode === "verify") setReview(null); setDirty(true); invalidate(); }} /></label>)}
            <div className="passportActions"><button type="submit" disabled={!form.objective?.trim()}><Save size={16} /> Save checkpoint</button><span>{dirty ? "Unsaved changes" : "Saved evidence is historical; verify before acting."}</span></div>
          </fieldset></form>
        </>}
        {tab === "Changes" && <>
          <div className="passportSectionHeading"><h2>What changed?</h2><span><FileClock size={15} /> Indexed activity</span></div>
          <p className="passportWarning">{data.changes.limitation}</p>
          {!data.changes.index_consistent && <p className="passportError">Index receipt is missing or inconsistent. Source verification is required.</p>}
          <p>{data.changes.indexed_files} indexed files. Checkpoint: {date(data.changes.since)}.</p>
          <button disabled={busy} onClick={() => run(async () => { invalidate(); await request("/api/ingest-repo"); await refresh(dirty); if (mounted.current) setMessage("Folder index refreshed. Review the indexed activity below."); })}><RefreshCw size={16} /> Refresh folder index</button>
          {!data.checkpoint ? <p>No checkpoint exists for comparison.</p> : !data.changes.items.length ? <p>No indexed activity since this checkpoint. This does not establish that the working folder is unchanged.</p> : <ul className="passportActivity">{data.changes.items.map((item, index) => <li key={index}><FileClock size={16} /><span>{item.path}</span><time>{date(item.indexed_at)}</time></li>)}</ul>}
          {data.changes.truncated && <p>Showing the latest 40 indexed entries. More activity is omitted.</p>}
          <details><summary>Explore change impact</summary><ImpactExplorer key={`${project.db_path}:${project.project}`} project={project} api={api} /></details>
        </>}
        {tab === "Decisions" && <>
          <div className="passportSectionHeading"><h2>Why did we decide that?</h2><span>{data.decisions_total} available decisions</span></div>
          <form onSubmit={event => { event.preventDefault(); run(async () => {
            try {
              await request("/api/memory", { text: decision, type: "decision", pramana: "sabda", confidence: 0.75, provenance: { verification_status: "unverified", metadata: { source: "passport-operator" } } });
            } catch (failure) {
              if (!failure.status) throw new Error("The decision may have been saved, but confirmation was lost. Refresh Passport and check the list before retrying. Your draft is preserved.");
              throw failure;
            }
            if (!mounted.current) return;
            setDecision("");
            try { await refresh(dirty); }
            catch { throw new Error("Decision saved, but the view could not refresh. Refresh Passport before adding it again."); }
            if (mounted.current) setMessage("Decision saved as unverified operator testimony.");
          }); }}><fieldset disabled={busy} className="passportForm"><label>Decision and reason<textarea aria-label="Decision and reason" required value={decision} onChange={event => setDecision(event.target.value)} maxLength={20000} rows={3} /></label><div><button type="submit" disabled={!decision.trim()}><Save size={16} /> Save decision</button></div></fieldset></form>
          <ul className="passportDecisions">{data.decisions.map(item => <li key={item.id}><p>{item.text}</p><span>Reported status: <strong>{item.verification}</strong> | {date(item.updated_at)}{item.truncated && " | Excerpt truncated"}</span></li>)}</ul>
          {!data.decisions.length && <p>No shareable decisions recorded. Private or restricted records are excluded.</p>}
          {data.decisions_truncated && <p>Showing the latest 40 eligible decisions.</p>}
        </>}
        {tab === "Handoff" && <>
          <div className="passportSectionHeading"><h2>What will this assistant receive?</h2><span>{selectedCount} selected items</span></div>
          <fieldset disabled={busy} className="passportSelection">
            <label className="passportAlias">Export label<input maxLength={100} value={selection.label} onChange={event => changeSelection({ label: event.target.value })} /></label>
            <label className="passportCheck"><input type="checkbox" checked={includeRevision} onChange={event => { setIncludeRevision(event.target.checked); invalidate(); }} /><span>Include local commit IDs and revision comparison</span></label>
            <div className="passportSelectionColumns"><div><h3>Checkpoint</h3>{fields.map(([key, label]) => <label className="passportCheck" key={key}><input type="checkbox" aria-label={`Include ${label.toLowerCase()}`} disabled={!data.checkpoint || dirty} checked={selection.checkpoint_fields.includes(key)} onChange={() => toggle("checkpoint_fields", key)} /><span>{label}</span></label>)}{dirty && <p>Save or discard your checkpoint edits before selecting it.</p>}
              <label className="passportCheck"><input type="checkbox" checked={selection.include_changes} onChange={event => changeSelection({ include_changes: event.target.checked })} /><span>Include index summary and relative paths</span></label></div>
              <div><h3>Decisions</h3>{data.decisions.map(item => <label className="passportCheck" key={item.id}><input type="checkbox" checked={selection.decision_ids.includes(item.id)} onChange={() => toggle("decision_ids", item.id)} /><span>{item.text}<small>{item.verification}{item.truncated ? " | Excerpt truncated" : ""}</small></span></label>)}{!data.decisions.length && <p>No eligible decisions.</p>}</div>
            </div>
            <button disabled={!selectedCount || !selection.label.trim() || dirty} onClick={() => run(async () => { invalidate(); const value = await buildPreview(); if (mounted.current) setPreview(value); })}><ArrowRight size={16} /> Preview handoff</button>
          </fieldset>
          {preview && <div className="passportPreview"><h3>Handoff preview</h3><p>{preview.redactions} known sensitive matches redacted. Review for private information the detector may miss.</p>
            {preview.revision_state?.startsWith("target_") && <p className="passportWarning">The revision needs review. This handoff contains historical notes only.</p>}
            <pre aria-label="Handoff preview" tabIndex={0}>{preview.markdown}</pre>
            <details><summary>JSON checksum (SHA-256, not a signature)</summary><code>{preview.sha256}</code></details>
            <label className="passportCheck"><input type="checkbox" disabled={busy} checked={reviewed} onChange={event => setReviewed(event.target.checked)} /><span>I reviewed this handoff for sensitive information</span></label>
            <div className="passportActions"><button disabled={!reviewed || busy} onClick={() => run(() => deliver("copy"))}><Clipboard size={16} /> Copy handoff</button><button disabled={!reviewed || busy} onClick={() => run(() => deliver("md"))}><Download size={16} /> Download Markdown</button><button disabled={!reviewed || busy} onClick={() => run(() => deliver("json"))}><Download size={16} /> Download JSON</button></div>
            <p className="passportLocal"><Check size={15} /> No assistant connection or automatic upload.</p>
          </div>}
        </>}
      </div>
    </>}
  </section>;
}
