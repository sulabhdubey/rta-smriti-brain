"""Bounded, privacy-safe diagnostics for retrieval behavior."""

from __future__ import annotations

import re
from time import perf_counter

from .db import get_project_settings, indexed_freshness, init_schema, search


DIAGNOSTIC_STOP_WORDS = frozenset({
    "and", "are", "for", "from", "how", "into", "not", "the", "this", "what", "when", "where", "which", "why",
})


def evaluate_operational_recall(conn, project, cases, *, limit=5):
    """Evaluate exact local source hits and abstentions without logging test data."""
    if not conn.execute("PRAGMA query_only").fetchone()[0]:
        raise ValueError("recall evaluation requires query-only mode")
    if not isinstance(cases, list) or not 1 <= len(cases) <= 32 or not 1 <= limit <= 10:
        raise ValueError("expected 1-32 cases and top-k between 1 and 10")
    if not conn.execute("SELECT 1 FROM projects WHERE name=?", (project,)).fetchone():
        raise ValueError("unknown project")
    version = conn.execute("PRAGMA data_version").fetchone()[0]
    ranks, missing, abstained = [], [], []
    for number, case in enumerate(cases, 1):
        if (not isinstance(case, dict) or not isinstance(case.get("query"), str)
                or not 1 <= len(case["query"].strip()) <= 512
                or not (set(case) == {"query", "abstain"} and case["abstain"] is True
                        or set(case) == {"query", "path"} and isinstance(case["path"], str) and case["path"])):
            raise ValueError(f"case {number} requires a query and either path or abstain=true")
        result = search(conn, case["query"], project=project, limit=limit, record_recall=False)
        state = result["retrieval"]["relevance"]["state"]
        if case.get("abstain"):
            passed = state == "insufficient"
            abstained.append(passed)
        else:
            paths = [item["path"] for item in result["chunks"]]
            passed = case["path"] in paths and state == "sufficient"
            ranks.append(paths.index(case["path"]) + 1 if passed else None)
        if not passed:
            missing.append(number)
    if conn.execute("PRAGMA data_version").fetchone()[0] != version:
        raise ValueError("project changed during evaluation; repeat with a stable index")
    return {"status": "failed" if missing else "ok", "cases": len(cases), "passed": len(cases) - len(missing),
            "limit": limit, "top_one": ranks.count(1), "positive_cases": len(ranks),
            "ranks": ranks, "abstentions": sum(abstained), "negative_cases": len(abstained),
            "failed_cases": missing}


def _query_terms(query: str) -> list[str]:
    terms = {
        token.casefold()
        for token in re.findall(r"[A-Za-z0-9_]+", str(query))
        if len(token) > 2 and token.casefold() not in DIAGNOSTIC_STOP_WORDS
    }
    return sorted(terms)


def _selection_reasons(item: dict, terms: list[str], retrieval: dict, freshness: dict) -> list[str]:
    text = f"{item.get('path') or ''}\n{item.get('text') or ''}".casefold()
    matched = [term for term in terms if term in text]
    reasons = []
    if matched:
        reasons.append(f"matched query terms: {', '.join(matched)}")
    if retrieval.get("mode") == "hybrid" and float(item.get("semantic_score") or 0) > 0:
        provider = str(retrieval.get("provider") or "local")
        reasons.append(
            "hash-hybrid retrieval contributed semantic support"
            if provider == "hash" else f"{provider} hybrid retrieval contributed semantic support"
        )
    if item.get("source_authority_score"):
        reasons.append("canonical source reranking raised this result for consequential context")
    if item.get("operational_priority"):
        reasons.append("operational source candidate; verify its contents before relying on it")
    if item.get("source_hash") and freshness.get("state") == "fresh":
        reasons.append("fresh indexed snapshot with source hash")
    elif item.get("source_hash"):
        reasons.append("indexed snapshot includes source hash")
    if not reasons:
        reasons.append("selected by bounded lexical ranking")
    return reasons


def retrieval_diagnostics(conn, query: str, *, project: str = "default", limit: int = 8) -> dict:
    init_schema(conn)
    bounded_limit = max(1, min(50, int(limit)))
    started = perf_counter()
    result = search(conn, query, project=project, limit=bounded_limit)
    latency_ms = round((perf_counter() - started) * 1000, 3)
    project_row = conn.execute("SELECT id FROM projects WHERE name = ?", (project,)).fetchone()
    project_id = int(project_row["id"]) if project_row else None
    source_count = chunk_count = embedding_count = 0
    parser_counts: dict[str, int] = {}
    warning_count = 0
    if project_id is not None:
        source_count = int(conn.execute(
            "SELECT COUNT(*) AS c FROM sources WHERE project_id = ? AND kind = 'file'", (project_id,),
        ).fetchone()["c"])
        chunk_count = int(conn.execute(
            "SELECT COUNT(*) AS c FROM chunks c JOIN sources s ON s.id = c.source_id WHERE s.project_id = ? AND s.kind = 'file'",
            (project_id,),
        ).fetchone()["c"])
        embedding_count = int(conn.execute(
            "SELECT COUNT(*) AS c FROM chunk_embeddings WHERE project_id = ?", (project_id,),
        ).fetchone()["c"])
        for row in conn.execute(
            "SELECT metadata_json FROM sources WHERE project_id = ? AND kind = 'file'", (project_id,),
        ):
            import json
            try:
                metadata = json.loads(row["metadata_json"] or "{}")
            except ValueError:
                metadata = {}
            parser = str(metadata.get("parser") or "unknown")
            parser_counts[parser] = parser_counts.get(parser, 0) + 1
            warning_count += len(metadata.get("parser_warnings") or [])
    settings = get_project_settings(conn, project) if project_row else {}
    diagnostics = []
    terms = _query_terms(query)
    freshness = indexed_freshness(conn, project)
    for index, item in enumerate(result.get("chunks", []), start=1):
        diagnostics.append({
            "path": item.get("path"),
            "text": item.get("text", ""),
            "ranking": {
                "position": index,
                "bm25_rank": item.get("rank"),
                "lexical_score": item.get("lexical_score", 1.0 / index),
                "semantic_score": item.get("semantic_score", 0.0),
                "hybrid_score": item.get("hybrid_score", 1.0 / index),
            },
            "evidence": {
                "source_hash": item.get("source_hash"),
                "verification_status": "indexed_snapshot",
            },
            "selection_reasons": _selection_reasons(item, terms, result.get("retrieval", {}), freshness),
        })
    truth_diagnostics = []
    for index, item in enumerate(result.get("truth", []), start=1):
        reasons = ["matched bounded temporal truth fields"]
        if item.get("contradictions"):
            reasons.append("claim is contradicted by an unresolved active branch")
        if item.get("validator_failures"):
            reasons.append("claim has a failed deterministic validator")
        if item.get("effective_state") != item.get("epistemic_state"):
            reasons.append(
                f"effective state is {item.get('effective_state')} rather than recorded {item.get('epistemic_state')}"
            )
        truth_diagnostics.append({
            **item,
            "ranking": {"position": index, "temporal_score": item.get("score")},
            "selection_reasons": reasons,
        })
    return {
        "status": "ok",
        "project": project,
        "query": str(query),
        "query_terms": terms,
        "latency_ms": latency_ms,
        "retrieval": result.get("retrieval", {}),
        "index": {
            "sources": source_count,
            "chunks": chunk_count,
            "embeddings": embedding_count,
            "embedding_coverage": round(embedding_count / chunk_count, 6) if chunk_count else 0.0,
            "configured_parser": settings.get("parser_adapter"),
            "parsers_used": parser_counts,
            "parser_warnings": warning_count,
        },
        "freshness": freshness,
        "results": diagnostics,
        "truth_results": truth_diagnostics,
    }
