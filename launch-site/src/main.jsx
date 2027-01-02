import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowRight,
  BrainCircuit,
  Check,
  ChevronRight,
  CircleDot,
  Clipboard,
  Code2,
  Database,
  ExternalLink,
  FileCode2,
  Github,
  GitBranch,
  LockKeyhole,
  Menu,
  MessageCircle,
  Network,
  Play,
  Search,
  ShieldCheck,
  Sparkles,
  TerminalSquare,
  X,
  Zap,
} from "lucide-react";
import "./styles.css";

const repositoryUrl = import.meta.env.VITE_REPOSITORY_URL || "https://github.com/sulabhdubey/rta-smriti-brain";
const releaseUrl = `${repositoryUrl}/releases/tag/v1.1.0-alpha.16`;
const releaseNotesUrl = `${repositoryUrl}/blob/main/docs/RELEASE_NOTES_v1.1.0-alpha.16.md`;
const ciRunUrl = `${repositoryUrl}/actions/workflows/ci.yml`;
const nativeRunUrl = `${repositoryUrl}/actions/workflows/binaries.yml`;
const productHuntUrl = "https://www.producthunt.com/products/rta-smriti-brain?launch=rta-smriti-brain&utm_source=website&utm_medium=referral&utm_campaign=v11b_release";
const featuredVideoUrl = "https://www.youtube.com/watch?v=AWzzmrCPe-A&t=1350s";


const installCommands = {
  windows: [
    "git clone https://github.com/sulabhdubey/rta-smriti-brain.git",
    "cd .\\rta-smriti-brain",
    "python -m venv .venv",
    "& .\\.venv\\Scripts\\python.exe -m pip install --upgrade pip",
    "& .\\.venv\\Scripts\\python.exe -m pip install .",
    '& .\\.venv\\Scripts\\rta-brain.exe start C:\\path\\to\\project --project my-project --brain-dir "$env:USERPROFILE\\Documents\\Rta-Smriti\\brains" --write-agents',
  ],
  macos: [
    "git clone https://github.com/sulabhdubey/rta-smriti-brain.git",
    "cd rta-smriti-brain",
    "python3 -m venv .venv",
    "./.venv/bin/python -m pip install --upgrade pip",
    "./.venv/bin/python -m pip install .",
    './.venv/bin/rta-brain start /path/to/project --project my-project --brain-dir "$HOME/.local/share/rta-smriti/brains" --write-agents',
  ],
  linux: [
    "git clone https://github.com/sulabhdubey/rta-smriti-brain.git",
    "cd rta-smriti-brain",
    "python3 -m venv .venv",
    "./.venv/bin/python -m pip install --upgrade pip",
    "./.venv/bin/python -m pip install .",
    './.venv/bin/rta-brain start /path/to/project --project my-project --brain-dir "$HOME/.local/share/rta-smriti/brains" --write-agents',
  ],
};
const agents = ["Codex", "Claude Code", "Cursor", "Zed", "OpenCode", "Gemini CLI", "Any MCP agent"];
const pramana = {
  pratyaksha: ["Observed", "Code, tests, files, and tool output", "#5eead4"],
  sabda: ["Trusted", "Human instruction and authoritative documentation", "#38bdf8"],
  anumana: ["Inferred", "Reasoned conclusions with explicit uncertainty", "#fbbf24"],
  smriti: ["Remembered", "Prior project knowledge and session handoffs", "#a78bfa"],
  kalpana: ["Hypothesized", "Ideas and possibilities that still need proof", "#f472b6"],
};

function Brand({ compact = false }) {
  return (
    <a className="brand" href="#top" aria-label="Rta-Smriti Brain home">
      <span className="brandMark"><BrainCircuit size={compact ? 18 : 22} /></span>
      <span><strong>Rta-Smriti</strong>{!compact && <small>Local AI project brain</small>}</span>
    </a>
  );
}

function CopyButton({ value, label = "Copy install command" }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  };
  return <button className="iconButton" onClick={copy} aria-label={label} title={label}>{copied ? <Check size={17} /> : <Clipboard size={17} />}</button>;
}

function HeroGraph() {
  const nodes = useMemo(() => [
    [13, 35, "file"], [24, 22, "memory"], [34, 43, "evidence"], [48, 18, "file"],
    [57, 37, "memory"], [69, 25, "evidence"], [81, 46, "file"], [91, 30, "memory"],
  ], []);
  return (
    <svg className="heroGraph" viewBox="0 0 100 60" aria-hidden="true">
      <path d="M13 35L24 22L34 43L48 18L57 37L69 25L81 46L91 30" />
      <path d="M13 35L34 43M24 22L48 18M48 18L69 25M57 37L81 46M69 25L91 30" />
      {nodes.map(([x, y, type], index) => <circle key={index} cx={x} cy={y} r={type === "evidence" ? 1.5 : 1} data-type={type} />)}
    </svg>
  );
}

function Hero() {
  return (
    <section className="hero" id="top">
      <img className="heroImage" src="./assets/project-reality-v1.1.0.png" alt="Rta-Smriti v1.1 Project Reality cockpit showing readiness, evidence coverage, and current release state" />
      <div className="heroScrim" />
      <HeroGraph />
      <div className="heroContent shell">
        <div className="eyebrow"><LockKeyhole size={14} /> v1.1 alpha.16 · Verified Operational Continuity · Local-first</div>
        <h1>Rta-Smriti Brain</h1>
        <p className="heroLead">A sovereign project-memory layer that reconciles repository evidence, temporal truth, decisions, work state, and local media into an inspectable reality for the next AI task.</p>
        <p className="buildCredit">Conceived and researched by <a href="https://github.com/sulabhdubey">Sulabh Dubey</a>. Built with <a href="https://openai.com/codex/">OpenAI Codex</a> as the primary AI engineering agent under maintainer review.</p>
        <div className="heroActions">
          <a className="primaryAction" href={releaseUrl}><TerminalSquare size={18} /> Get current release <ArrowRight size={17} /></a>
          <a className="secondaryAction" href="#demo"><Play size={17} /> Watch the product</a>
        </div>
        <a className="launchConversation" href={productHuntUrl}><MessageCircle size={15} /> Live on Product Hunt <span>Join the conversation</span><ExternalLink size={13} /></a>
        <div className="heroProof" aria-label="Product proof points">
          <span><strong>6</strong> MCP host recipes</span>
          <span><strong>3 OS</strong> release targets</span>
          <span><strong>0</strong> cloud accounts required</span>
        </div>
      </div>
      <a className="nextCue" href="#why" aria-label="Continue to product story"><span>Why it exists</span><ChevronRight size={15} /></a>
    </section>
  );
}

function RecognitionBand() {
  return (
    <aside className="recognitionBand" aria-label="Independent coverage">
      <div className="shell recognitionInner">
        <span><CircleDot size={13} /> Independent coverage</span>
        <div className="recognitionLinks">
          <a href={featuredVideoUrl} target="_blank" rel="noreferrer">
            <strong>Featured on The Next New Thing</strong>
            <small>Watch the Rta-Smriti segment</small>
            <ExternalLink size={14} />
          </a>
        </div>
      </div>
    </aside>
  );
}

function Header() {
  const [open, setOpen] = useState(false);
  return (
    <header className="siteHeader">
      <div className="shell headerInner">
        <Brand />
        <nav className={open ? "siteNav open" : "siteNav"} aria-label="Main navigation">
          <a href="#release" onClick={() => setOpen(false)}>Latest release</a>
          <a href="#product" onClick={() => setOpen(false)}>Product</a>
          <a href="#architecture" onClick={() => setOpen(false)}>Architecture</a>
          <a href="#difference" onClick={() => setOpen(false)}>Why different</a>
          <a href="#install" onClick={() => setOpen(false)}>Install</a>
          {repositoryUrl && <a className="navGithub" href={repositoryUrl} onClick={() => setOpen(false)}><Github size={16} /> Get source</a>}
        </nav>
        <button className="menuButton" onClick={() => setOpen((value) => !value)} aria-label={open ? "Close menu" : "Open menu"}>{open ? <X /> : <Menu />}</button>
      </div>
    </header>
  );
}

function ProblemBand() {
  return (
    <section className="problemBand" id="why">
      <div className="shell problemGrid">
        <div>
          <span className="sectionIndex">01 / THE PROBLEM</span>
          <h2>Every new AI chat forgets the project.</h2>
        </div>
        <div className="problemCopy">
          <p>Architecture, release rules, prior failures, browser work, and human decisions disappear across sessions. Developers pay the tax in repeated explanations, broad repo scans, and tokens spent rebuilding context.</p>
          <p className="solutionLine"><Sparkles size={19} /> Rta-Smriti moves memory out of the chat and into the project.</p>
        </div>
      </div>
    </section>
  );
}

const featureTabs = [
  ["passport", "Passport", Clipboard, "Resume a project, record decisions, and review a selective handoff. Captured from the fictional operator fixture; no customer data.", "./assets/project-passport-v1.1-alpha8.png"],
  ["reality", "Project Reality", BrainCircuit, "Inspect readiness, decision debt, coverage, change impact, conflicts, and governed media evidence.", "./assets/project-reality-v1.1.0.png"],
  ["graph", "Graph", Network, "See files, imports, symbols, memories, and evidence as one inspectable project system.", "./assets/dashboard-hero-v1.0.2.png"],
  ["files", "Files", FileCode2, "Browse the indexed public release tree, preview exact source, and add paths to the next task.", "./assets/file-explorer-v1.0.2.png"],
  ["truth", "Truth", Database, "Inspect accepted claims, recorded time, valid time, provenance, contradictions, and validator health.", "./assets/truth-timeline-v1.0.2.png"],
  ["capture", "Capture", Zap, "Review bounded agent events, source authorization, replay order, privacy controls, and capture diagnostics.", "./assets/universal-capture-v1.0.2.png"],
  ["federation", "Team Brain", GitBranch, "Share selected encrypted project memory through explicit scopes, device permissions, offline sync, and auditable decisions.", "./assets/governed-federation-v1.1b.png"],
];

function ProductSection() {
  const [active, setActive] = useState("passport");
  const current = featureTabs.find(([id]) => id === active);
  return (
    <section className="productSection" id="product">
      <div className="shell">
        <div className="sectionHeading">
          <span className="sectionIndex">03 / THE OPERATOR CONSOLE</span>
          <h2>Memory you can inspect, not magic you have to trust.</h2>
        </div>
        <div className="featureTabs" role="tablist" aria-label="Product views">
          {featureTabs.map(([id, label, Icon]) => <button key={id} role="tab" aria-selected={active === id} onClick={() => setActive(id)}><Icon size={16} /> {label}</button>)}
        </div>
        <div className="productFrame">
          <img src={current[4]} alt={`Rta-Smriti ${current[1]} operator view`} />
          <div className="frameCaption"><span>{current[1]}</span><p>{current[3]}</p></div>
        </div>
      </div>
    </section>
  );
}

function Architecture() {
  const stages = [
    ["Inputs", "Repositories, decisions, opt-in agent events", GitBranch],
    ["Private capture", "Bounded spool, redaction, normalization", LockKeyhole],
    ["Truth + context", "Bitemporal evidence, governed packs", Database],
    ["Governed exchange", "Optional encrypted scopes and review", ShieldCheck],
    ["Any agent", "Paste, CLI, skill, or MCP gateway", BrainCircuit],
  ];
  return (
    <section className="architecture" id="architecture">
      <div className="shell">
        <div className="sectionHeading rowHeading">
          <div><span className="sectionIndex">04 / ARCHITECTURE</span><h2>Small enough to understand. Strong enough to reuse.</h2></div>
          <p>Universal Capture feeds an append-only local journal. Bitemporal truth and the context compiler decide what an agent may receive; captured text never promotes itself.</p>
        </div>
        <div className="architectureFlow">
          {stages.map(([title, copy, Icon], index) => (
            <React.Fragment key={title}>
              <article><span><Icon size={23} /></span><strong>{title}</strong><p>{copy}</p></article>
              {index < stages.length - 1 && <ArrowRight className="flowArrow" size={20} />}
            </React.Fragment>
          ))}
        </div>
        <div className="architectureFacts">
          <span><Check size={15} /> Python 3.11+</span><span><Check size={15} /> Private bounded spool</span><span><Check size={15} /> Bitemporal SQLite truth</span><span><Check size={15} /> Governed context compiler</span><span><Check size={15} /> Capability-separated MCP</span><span><Check size={15} /> Ed25519 + encrypted snapshots</span>
        </div>
      </div>
    </section>
  );
}

function PramanaSection() {
  const [active, setActive] = useState("pratyaksha");
  const [label, copy, color] = pramana[active];
  return (
    <section className="pramanaSection">
      <div className="shell pramanaGrid">
        <div>
          <span className="sectionIndex">05 / EVIDENCE-AWARE MEMORY</span>
          <h2>A fact, an instruction, and a hypothesis are not the same thing.</h2>
          <p>Rta-Smriti uses a Vedic-inspired pramana model to preserve how knowledge became known, not just what the text says.</p>
        </div>
        <div className="pramanaControl">
          <div className="pramanaTabs" role="tablist" aria-label="Pramana evidence classes">
            {Object.keys(pramana).map((key) => <button key={key} id={`pramana-tab-${key}`} role="tab" aria-controls="pramana-panel" aria-selected={active === key} onClick={() => setActive(key)}>{key}</button>)}
          </div>
          <div className="pramanaResult" id="pramana-panel" role="tabpanel" aria-labelledby={`pramana-tab-${active}`} style={{ "--pramana-color": color }}>
            <CircleDot size={28} />
            <span><strong>{label}</strong><p>{copy}</p></span>
          </div>
        </div>
      </div>
    </section>
  );
}

function Difference() {
  const rows = [
    ["Plain second brain", "Notes", "Event-backed project truth + evidence"],
    ["Code indexer", "File search", "Durable memory + governed context packs"],
    ["Vector memory", "Similar text", "Trust class + time + freshness + receipts"],
    ["Agent chat memory", "One vendor", "Bounded opt-in capture across agents"],
    ["MCP memory server", "Tools only", "Capability-separated CLI + MCP + console"],
    ["Hosted team memory", "Server owns the shared state", "Local brains + optional opaque relay"],
  ];
  return (
    <section className="difference" id="difference">
      <div className="shell">
        <div className="sectionHeading rowHeading">
          <div><span className="sectionIndex">06 / THE DIFFERENCE</span><h2>Not another notes app. Not another black-box memory.</h2></div>
          <p>The product combines repository structure, durable human knowledge, session handoffs, evidence strength, and agent-ready output.</p>
        </div>
        <div className="comparisonTable" role="table" aria-label="Rta-Smriti comparison">
          <div className="comparisonHead" role="row"><span role="columnheader">Category</span><span role="columnheader">Usually stops at</span><span role="columnheader">Rta-Smriti adds</span></div>
          {rows.map((row) => <div className="comparisonRow" role="row" key={row[0]}>{row.map((cell, i) => <span role="cell" key={cell} className={i === 2 ? "highlightCell" : ""}>{i === 2 && <Check size={15} />}{cell}</span>)}</div>)}
        </div>
      </div>
    </section>
  );
}

function AgentRail() {
  return <section className="agentRail"><div className="shell"><span>ONE BRAIN</span><div tabIndex="0" aria-label="Supported coding agents">{agents.map((agent) => <strong key={agent}>{agent}</strong>)}</div><span>ANY AGENT</span></div></section>;
}

function Demo() {
  return (
    <section className="demoSection" id="demo">
      <div className="shell demoGrid">
        <div>
          <span className="sectionIndex">07 / v1 PRODUCT TOUR</span>
          <h2>From project evidence to governed continuity in sixty seconds.</h2><p className="demoVersionNote">Captured from v1.0.2. It shows the Project Reality foundation; the v1.1 Trusted Lifecycle Supervisor is not depicted in this video.</p>
          <ol>
            <li><span>1</span>Start one canonical project brain.</li>
            <li><span>2</span>Capture bounded agent activity without promoting it to truth.</li>
            <li><span>3</span>Reconcile truth, evidence, and Project Reality.</li>
            <li><span>4</span>Compile a bounded pack for any agent.</li>
          </ol>
        </div>
        <div className="demoVisual">
          <video controls preload="metadata" poster="./assets/rta-smriti-v1.0.2-product-demo-poster.png" aria-label="60-second Rta-Smriti Brain v1 product tour captured from v1.0.2">
            <source src="./assets/rta-smriti-v1.0.2-product-demo.mp4" type="video/mp4" />
            Your browser does not support embedded video. <a href="./assets/rta-smriti-v1.0.2-product-demo.mp4">Open the v1 product tour captured from v1.0.2.</a>
          </video>
        </div>
      </div>
    </section>
  );
}

function Install() {
  const [platform, setPlatform] = useState("windows");
  const labels = { windows: "Windows", macos: "macOS", linux: "Linux" };
  const commands = installCommands[platform];
  return (
    <section className="installSection" id="install">
      <div className="shell installGrid">
        <div><span className="sectionIndex">08 / START LOCAL</span><h2>Install locally. Start a project in one command.</h2><p>The v1 prerelease ships verified source, standalone binaries for Windows, macOS, and Linux, a universal wheel, SBOMs, and checksums.</p><p><a href={releaseNotesUrl}>v1.1.0-alpha.16 release notes</a> · <a href={releaseUrl}>Release assets</a> · <a href={ciRunUrl}>CI matrix</a> · <a href={nativeRunUrl}>Native builds</a></p><p><a href="./evidence-demo/">Inspect the executable evidence demo</a>: corrections, recorded checks, conflicts and a context receipt.</p><p>Check <a href={`${repositoryUrl}/blob/main/docs/VERIFIED_OPERATIONAL_CONTINUITY.md`}>what is safe to resume</a> or <a href={`${repositoryUrl}/blob/main/docs/AGENT_SETUP.md`}>review Unified Agent Setup</a> for optional capture and recall. Normal AI host use can consume subscription or API usage.</p></div>
        <div>
          <div className="platformSwitch" role="tablist" aria-label="Installation platform">
            {Object.entries(labels).map(([id, label]) => <button key={id} role="tab" aria-selected={platform === id} onClick={() => setPlatform(id)}>{label}</button>)}
          </div>
          <div className="terminalBlock">
            <div className="terminalHeader"><span><i /> <i /> <i /></span><strong>{labels[platform]}</strong><CopyButton value={commands.join("\n")} label={`Copy ${labels[platform]} install commands`} /></div>
            {commands.map((command) => <code key={command}><span>$</span> {command}</code>)}
          </div>
        </div>
      </div>
    </section>
  );
}

function Footer() {
  return (
    <footer><div className="shell footerGrid"><Brand compact /><p>Conceived by Sulabh Dubey. Built with OpenAI Codex.</p><div><a href="#install">Install</a><a href={`${repositoryUrl}/blob/main/CONTRIBUTORS.md`}>Build provenance</a><a href={`${repositoryUrl}/blob/main/SECURITY.md`}>Security & privacy</a><a href="./LICENSE.txt">MIT License</a><a href={productHuntUrl}>Product Hunt <ExternalLink size={13} /></a>{repositoryUrl && <a href={repositoryUrl}>Get source <ExternalLink size={13} /></a>}</div></div></footer>
  );
}

function ReleaseStory() {
  const releases = [
    ["v0.6", "Hardened runtime", "Cross-platform lifecycle, parsing, hybrid retrieval, signed and encrypted snapshots."],
    ["v0.7", "Temporal truth", "Append-only event sourcing with recorded time, valid time, claims, evidence, and contradictions."],
    ["v0.8", "Context compiler", "Capability-bound, privacy-aware packs with fixed-point scoring, receipts, and abstention."],
    ["v0.9.1", "Operator-ready Universal Capture", "Progressive multi-project loading, race-safe project isolation, bounded capture diagnostics, and verified cross-platform artifacts."],
    ["v1.0.1", "Operator-ready Project Reality", "Deterministic readiness, project twin, decision debt, coverage, change impact, and race-safe local operator interfaces."],
    ["v1.0.2", "Hardened operator lifecycle", "Hidden Windows startup, shared terminal-independent workers, Watchdog-first sync, adaptive polling, and WCAG AA corrections."],
    ["v1.0.3", "Recoverable local operation", "Expired console capabilities become a guided reopen flow; newer-schema launchers provide non-mutating upgrade instructions."],
    ["v1.0.4", "Isolated installed launchers", "Installed CLI and MCP wrappers ignore stale checkout packages while preserving script and native-binary behavior."],
    ["v1.1A", "Trusted local operation", "Independent health axes, preview-confirmed lifecycle changes, schema-safe recovery, progressive retrieval, host profiles, and sealed review bundles."],
    ["v1.1B", "Governed federation", "Optional encrypted scopes, peer permissions, offline reconciliation, revocation, quarantine, and audience-bound review bundles."],
    ["v1.1.0-alpha.7", "Quieter background work", "CPU-paced indexing and continuity discovery, filtered filesystem events, and faster incremental refreshes. Cooperative targets are not hard CPU or temperature limits."],
    ["v1.1.0-alpha.8", "Project Passport", "Resume work, inspect indexed activity, record decisions, and review a selective handoff. Bounded health checks and safer identity handling accompany the new workflow."],
    ["v1.1.0-alpha.9", "Verified Source Lens", "Find indexed Python symbols, outline current files, and expand exact source lines tied to the same revision. CLI and MCP access, with no new workers or cloud calls."],
    ["v1.1.0-alpha.10", "Cross-Agent Continuity", "Bring selected checkpoints and decisions into Codex or Claude Code at session start. Separate project and host consent; no new daemon. Supplied text may reach the host's model provider."],
    ["v1.1.0-alpha.11", "Explainable Change Impact", "Trace indexed relationships in graph or list view, inspect bounded evidence and review a handoff before sharing. No new worker or cloud service; indexed hints are not proof of breakage."],
    ["v1.1.0-alpha.12", "Unified Agent Setup", "Review host settings, explicitly consent to prompt/reply capture and model disclosure, then recall bounded history. Native Codex pilot verified; Claude model handoff remains unverified."],
    ["v1.1.0-alpha.13", "Evidence status preserved", "Carry recorded validator failures, expiry and explicit conflicts into compiled context. Inspect the fictional proof and selection receipt. Checks remain explicit, not automatic semantic revalidation."],
    ["v1.1.0-alpha.14", "Verified Operational Continuity", "Check the latest handoff against current files, approvals and recorded job outcomes before resuming. Missing evidence stays visible."],
    ["v1.1.0-alpha.15", "Verified project recovery", "Check the intended revision, inspect missing evidence and stop a task check without approving anything. Passport rechecks the checkout before sharing."],
    ["v1.1.0-alpha.16", "More precise recall", "Find the decision by item ID or by asking what failed and what alternative is still under review. Private checkpoints stay out of MCP responses."],
  ];
  return (
    <section className="releaseStory" id="release">
      <div className="shell">
        <div className="sectionHeading rowHeading">
          <div><span className="sectionIndex">02 / CURRENT PRERELEASE</span><h2>Verified Operational Continuity: check before resuming.</h2></div>
          <div><p>Compare the last handoff with current files, acceptance records and recorded job outcomes. Missing evidence or conflicting decisions pause the handoff for review.</p><p>A three-turn native Codex pilot recovered a corrected decision. Native Claude capture/recall and cross-host handoff remain unverified. Selected context can reach the host's model provider; history is not automatically verified truth.</p><a href={`${repositoryUrl}/blob/main/docs/VERIFIED_OPERATIONAL_CONTINUITY.md`}>Read the recovery guide <ArrowRight size={15} /></a></div>
        </div>
        <div className="releaseTrack">
          {releases.map(([version, title, copy], index) => <article className={index === releases.length - 1 ? "current" : ""} key={version}><span>{version}</span><strong>{title}</strong><p>{copy}</p></article>)}
        </div>
        <div className="releaseProof">
          <img src="./assets/project-reality-v1.1.0.png" alt="Rta-Smriti v1.1 Project Reality cockpit with bounded cognition evidence" />
          <div><span className="sectionIndex">PROJECT REALITY</span><h3>Know what is ready, stale, conflicted, or unsupported.</h3><p>Project Cognition projects deterministic readiness, decision debt, knowledge coverage, change impact, project-twin observations, and governed media evidence without granting the agent execution authority.</p><a href={`${repositoryUrl}/blob/main/docs/change-impact.md`}>Explore Change Impact <ArrowRight size={15} /></a><p>This Project Reality image retains its v1.1 capture label; it is not a screenshot of Unified Agent Setup or the Impact explorer.</p></div>
        </div>
      </div>
    </section>
  );
}

function LandingPage() {
  useEffect(() => {
    const observer = new IntersectionObserver((entries) => entries.forEach((entry) => entry.target.classList.toggle("revealed", entry.isIntersecting)), { threshold: 0.12 });
    document.querySelectorAll("section:not(.hero)").forEach((section) => observer.observe(section));
    return () => observer.disconnect();
  }, []);
  return <><Header /><main><Hero /><RecognitionBand /><ProblemBand /><ReleaseStory /><ProductSection /><Architecture /><PramanaSection /><Difference /><AgentRail /><Demo /><Install /></main><Footer /></>;
}

const assetContent = {
  social: ["Give every project an inspectable reality.", "The v1 release combines Project Cognition, bitemporal truth, governed context, and local evidence for any AI coding agent.", "dashboard"],
  "gallery-1": ["Your AI starts from governed project truth.", "Repository evidence, bounded capture, durable decisions, and structured checkpoints — compiled locally for the next task.", "dashboard"],
  "gallery-2": ["One brain. Any agent.", "Codex · Claude Code · Cursor · Zed · OpenCode · Gemini CLI · MCP", "agents"],
  "gallery-3": ["Evidence, not vibes.", "Observed facts, trusted instructions, inferences, memories, and hypotheses stay meaningfully different.", "pramana"],
  "gallery-4": ["10,000 synthetic files. One focused pack.", "A public, reproducible performance fixture exercises bounded local retrieval without exposing a private repository.", "performance"],
};

function AssetBoard({ name }) {
  if (name === "thumbnail") return <div className="assetCanvas thumbnailAsset"><Brand compact /><BrainCircuit /><strong>Rta-Smriti</strong><span>Local AI project brain</span></div>;
  const content = assetContent[name] || assetContent["gallery-1"];
  const assetClass = name === "social" ? "galleryAsset dashboard socialAsset" : `galleryAsset ${content[2]}`;
  return (
    <div className={`assetCanvas ${assetClass}`}>
      <div className="assetTop"><Brand compact /><span>LOCAL ONLY</span></div>
      <div className="assetCopy"><small>RTA-SMRITI BRAIN · v1.1B ALPHA</small><h1>{content[0]}</h1><p>{content[1]}</p></div>
      {content[2] === "dashboard" && <img src="./assets/project-reality-v1.1.0.png" alt="" />}
      {content[2] === "agents" && <div className="assetAgentOrbit"><BrainCircuit />{agents.slice(0, 7).map((agent, i) => <span key={agent} style={{ "--i": i }}>{agent}</span>)}</div>}
      {content[2] === "pramana" && <div className="assetPramana">{Object.entries(pramana).map(([key, value]) => <span key={key} style={{ "--color": value[2] }}><i />{key}<small>{value[0]}</small></span>)}</div>}
      {content[2] === "performance" && <div className="assetMetric"><span><strong>10,000</strong>synthetic files</span><ArrowRight /><span><strong>1</strong>task-specific pack</span></div>}
      <div className="assetFooter"><span>v1.1B · Governed Federation · Trusted Lifecycle · Project Reality</span><strong>rta-smriti</strong></div>
    </div>
  );
}

const asset = new URLSearchParams(window.location.search).get("asset");
createRoot(document.getElementById("root")).render(asset ? <AssetBoard name={asset} /> : <LandingPage />);
