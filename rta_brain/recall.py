"""Bounded local query cues. Synonyms help discovery; they never establish approval."""
import re


_ID = re.compile(r"(?<![a-z0-9])[a-z]{1,12}\d{1,10}(?:[-_]\d{1,10})*(?![a-z0-9])", re.I | re.ASCII)
_BATCH = re.compile(r"(?<![a-z0-9])(week|batch)[ _-]*0*(\d{1,9})(?!\d)", re.I | re.ASCII)
_ARCHIVE = re.compile(r"(?:^|/)(?:archives?|historical|obsolete|superseded|deprecated|backups?|legacy)(?:[/._-]|$)", re.I)
_GROUPS = (
    ("rejected", "reject", "declined", "failed", "refused", "rejection"),
    ("alternative", "fallback", "substitute", "replacement", "option", "alternate"),
    ("pending", "awaiting", "unresolved", "outstanding"),
    ("blocked", "blocker", "blocking", "blockers"),
    ("decision", "decided", "choice", "rationale"),
    ("handoff", "handover", "transition"),
)
_EQUIVALENTS = {word: group for group in _GROUPS for word in group}


def identifiers(text):
    return tuple(dict.fromkeys(m[0].lower() for m in _ID.finditer(text)
                               if not re.fullmatch(r"v\d+", m[0], re.I)))[:8]


def batches(text):
    return {(m[1].lower(), int(m[2])) for m in _BATCH.finditer(text)}


def historical(path):
    return bool(_ARCHIVE.search(path.replace("\\", "/")))


def canonical(term):
    return _EQUIVALENTS[term][0] if term in _EQUIVALENTS else term


def concepts(text):
    return {canonical(t) for t in re.findall(r"[a-z]+", text.lower())}


def decision_supported(query, results):
    """A request for both a rejection and an alternative needs linked evidence."""

    needed = {"rejected", "alternative"}
    if not needed <= concepts(query):
        return True
    keys = set(identifiers(query))
    scope = batches(query)
    for kind in ("memories", "chunks", "truth"):
        for hit in results.get(kind, []):
            text = str(hit.get("text") or hit.get("object") or "")
            locator = str(hit.get("path") or "") + "\n" + text
            if (needed <= concepts(text) and keys <= set(identifiers(locator))
                    and scope <= batches(locator) and not historical(hit.get("path") or "")):
                return True
    return False


def document_hits(conn, project_id, words):
    """Match specific document names, including those absent from FTS body text."""
    terms = {t.lower() for t in words if len(t) >= 3}
    if not terms or len(terms) > 6:
        return {}
    # Walk the covering index, not source bodies. The caller will retrieve only
    # indexed chunks and apply the same visibility and revision checks as FTS.
    where = " OR ".join("title LIKE ?" for _ in terms)
    rows = conn.execute(
        f"SELECT id, title FROM sources WHERE project_id=? AND kind='file' AND ({where}) LIMIT 256",
        (project_id, *(f"%{term}%" for term in sorted(terms))),
    )
    hits = {}
    for sid, path in rows:
        stem, _, ext = path.lower().rsplit("/", 1)[-1].rpartition(".")
        if ext not in {"md", "txt", "rst", "mdx"} or historical(path):
            continue
        tokens = set(re.findall(r"[a-z0-9]+", stem))
        if tokens and tokens <= terms:
            hits[sid] = 2 + len(tokens)
        elif len(terms) > 1 and terms <= tokens:
            hits[sid] = 1
        if len(hits) >= 32:
            break
    return hits


def fts_terms(query, words):
    ids = identifiers(query)
    if ids:
        # A late identifier must not be lost behind the first eight common words.
        return " OR ".join('"' + key + '"' for key in ids)
    selected = list(words[:8])
    for word in words[:32]:
        group = _EQUIVALENTS.get(word.lower(), ())
        for term in group:
            if term not in selected:
                selected.append(term)
        if len(selected) >= 16:
            break
    return " OR ".join(selected[:16])


def excerpt(text, query, size):
    """Center a bounded, verbatim passage on evidence rather than the file header."""
    if len(text) <= size:
        return text
    ids = set(identifiers(query))
    anchor = next((m.start() for m in _ID.finditer(text) if m[0].lower() in ids), None)
    if anchor is None:
        terms = {canonical(t) for t in re.findall(r"[a-z0-9_]{4,}", query.lower())[:32]}
        hits = [m for m in re.finditer(r"[A-Za-z0-9_]{4,}", text)
                if canonical(m[0].lower()) in terms]
        anchor = max(hits, key=lambda m: len(m[0])).start() if hits else 0
    # Keep enough trailing space to include the disposition and its rationale.
    lead = min(24, size // 4) if ids else size // 4
    start = min(max(0, anchor - lead), len(text) - size)
    return text[start:start + size]
