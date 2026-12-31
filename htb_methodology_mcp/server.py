#!/usr/bin/env python3
"""Standalone MCP stdio server: `search_methodology` over cross-category CTF technique cards.

Self-contained — no Qdrant, no database, no network. Cards and vectors are bundled next to
this file. The default lexical index needs no model; optional semantic indexes use BGE-large.
Transport is newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio).

Env: HTB_METHKB_EXCLUDE="cap,active" hides those source machines' own cards (so the tool
can't leak the writeup of the box you're currently solving). Optional; default shows all.
"""
import json
import os
import sys
import hashlib
import ipaddress
import re
from functools import lru_cache
from pathlib import Path

# stdout is the JSON-RPC channel; any library print() would corrupt it. Keep the real stdout
# for protocol writes and send everything else (model download logs, etc.) to stderr.
_OUT = sys.stdout
sys.stdout = sys.stderr

_HERE = Path(__file__).resolve().parent
_cards = None
_vecs = None
_model = None
_vector_backend = None


def _load_data():
    global _cards, _vecs, _vector_backend
    if _cards is None:
        import numpy as np
        _cards = json.loads((_HERE / "cards.json").read_text())
        _vecs = np.load(_HERE / "vectors.npy")  # (N, 1024) float32, unit-norm
        metadata_path = _HERE / "vectors_meta.json"
        metadata = json.loads(metadata_path.read_text()) if metadata_path.exists() else {
            "backend": "fastembed-bge-large-en-v1.5"
        }
        _vector_backend = metadata.get("backend")
        if _vector_backend not in ("hash-ngram-v1", "fastembed-bge-large-en-v1.5"):
            raise ValueError(f"Unsupported vector backend: {_vector_backend!r}")
        if _vecs.ndim != 2 or len(_cards) != _vecs.shape[0]:
            raise ValueError("cards.json and vectors.npy have incompatible dimensions")
    return _cards, _vecs


def _embed_query(query: str):
    return _embed_query_cached(query, _vector_backend)


@lru_cache(maxsize=256)
def _embed_query_cached(query: str, backend: str):
    import numpy as np
    global _model
    if backend == "hash-ngram-v1":
        v = _hash_embed(query)
    elif backend == "fastembed-bge-large-en-v1.5":
        if _model is None:
            from fastembed import TextEmbedding
            _model = TextEmbedding("BAAI/bge-large-en-v1.5")
        v = np.asarray(next(iter(_model.query_embed(query))), dtype=np.float32)
    else:
        raise RuntimeError(f"Unsupported query embedding backend: {backend!r}")
    return v / (np.linalg.norm(v) + 1e-12)


def _hash_embed(text: str):
    """Create the matching offline lexical embedding for a hash-based index."""
    import numpy as np
    dimension = 1024
    v = np.zeros(dimension, dtype=np.float32)
    words = re.findall(r"[a-z0-9_]+", text.lower())
    for word in words:
        if len(word) >= 3:
            terms = [word]
            terms.extend(f"{word[i:i+3]}" for i in range(len(word) - 2))
        else:
            terms = [word]
        for term in terms:
            digest = hashlib.sha256(term.encode("utf-8")).digest()
            bucket = int.from_bytes(digest[:4], "little") % dimension
            sign = 1.0 if digest[4] & 1 else -1.0
            v[bucket] += sign
    return v


def _excluded():
    return {m.strip().lower() for m in os.environ.get("HTB_METHKB_EXCLUDE", "").split(",") if m.strip()}


def _normalize_host(value: str):
    value = value.strip().rstrip(".").lower()
    if not value or any(char in value for char in "/:@?#") or any(char.isspace() for char in value):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        try:
            host = value.encode("idna").decode("ascii")
        except UnicodeError:
            return None
        if len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            return None
        return host


def _matching_assessment_scope(target: str):
    host = _normalize_host(target)
    if host is None:
        return None
    entries = [item.strip().lower() for item in
               os.environ.get("CTF_METHODOLOGY_ASSESSMENT_SCOPE", "").split(",") if item.strip()]
    if not entries:
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    for entry in entries:
        if address is not None:
            try:
                if address in ipaddress.ip_network(entry, strict=False):
                    return entry
            except ValueError:
                pass
            continue
        if entry.startswith("*."):
            domain = _normalize_host(entry[2:])
            if domain and host.endswith("." + domain):
                return entry
        elif _normalize_host(entry) == host:
            return entry
    return None


def _assessment_target_allowed(target: str):
    return _matching_assessment_scope(target) is not None


def _search_methodology(args: dict) -> str:
    import numpy as np

    query = (args.get("query") or "").strip()
    if not query:
        return "Error: 'query' is required."
    mode = (args.get("mode") or "ctf").strip().lower()
    if mode not in ("ctf", "authorized_assessment"):
        return "Error: mode must be 'ctf' or 'authorized_assessment'."
    target = (args.get("target") or "").strip()
    scope_entry = None
    if mode == "authorized_assessment":
        if args.get("authorized") is not True:
            return "Assessment mode requires authorized=true for an explicitly approved engagement."
        if not target:
            return "Assessment mode requires a target host or IP inside the configured scope."
        scope_entry = _matching_assessment_scope(target)
        if scope_entry is None:
            return ("Target is not in the local assessment allowlist. Configure "
                    "CTF_METHODOLOGY_ASSESSMENT_SCOPE with exact hostnames, *.domain entries, "
                    "IP addresses, or CIDR ranges.")
    limit = max(1, min(int(args.get("limit") or 6), 20))
    phase = (args.get("phase") or "").strip().lower()
    category = (args.get("category") or "").strip().lower()
    ctf_format = (args.get("ctf_format") or "").strip().lower()
    if ctf_format and ctf_format not in ("jeopardy", "attack-defense", "mixed"):
        return "Error: ctf_format must be 'jeopardy', 'attack-defense', or 'mixed'."
    cards, vecs = _load_data()
    scores = vecs @ _embed_query(query)  # cosine, since both are unit-norm
    excl = _excluded()
    eligible = []
    for i, p in enumerate(cards):
        if p.get("machine_name", "").lower() in excl:
            continue
        if phase and (p.get("phase", "").lower() != phase):
            continue
        if category and (p.get("category", "").lower() != category):
            continue
        if ctf_format and ctf_format not in p.get("ctf_formats", ["jeopardy", "mixed"]):
            continue
        eligible.append(i)
    if not eligible:
        return f"No methodology cards for: {query!r}"
    eligible_scores = scores[eligible]
    take = min(limit, len(eligible))
    if take < len(eligible):
        top_positions = np.argpartition(eligible_scores, -take)[-take:]
    else:
        top_positions = range(len(eligible))
    order = sorted((eligible[position] for position in top_positions),
                   key=lambda i: float(scores[i]), reverse=True)
    picked = [(float(scores[i]), cards[i]) for i in order]
    if not picked:
        return f"No methodology cards for: {query!r}"
    if mode == "authorized_assessment":
        normalized_target = _normalize_host(target)
        lines = [
            "# Authorized Assessment Reference",
            "",
            "## Scope",
            f"- Target: `{normalized_target}`",
            f"- Matched local allowlist entry: `{scope_entry}`",
            "- Authorization: asserted by the caller; verify written permission and rules of engagement independently.",
            "- Boundaries: reference-only output; no exploit steps, payloads, data access, or service-impacting tests.",
            "",
            "## Assessment Notes",
            "- Status: methodology references only; these are not confirmed findings.",
            "- Safe evidence: use approved synthetic data or configuration references; record minimal timestamps and redact secrets and personal data.",
            "- Handling: keep evidence in the engagement's approved storage and retention process.",
            "",
            "## Relevant References",
        ]
    else:
        lines = [f"{len(picked)} methodology card(s) for {query!r}:\n"]
    for i, (score, p) in enumerate(picked, 1):
        cues = "; ".join(p.get("recon_cues", []) or [])
        if mode == "authorized_assessment":
            detection = p.get("detection_ideas") or (
                "Review relevant authentication, authorization, configuration, and application "
                "events; alert on unexpected changes and missing telemetry."
            )
            remediation = p.get("remediation") or (
                "Address the confirmed root cause with supported controls, least privilege, "
                "and current patches; verify the change in staging."
            )
            lines.extend([
                "",
                f"### {i}. {p.get('vuln_class', 'Reference')} ({p.get('category', 'misc')})",
                f"- CTF formats: {', '.join(p.get('ctf_formats', ['jeopardy', 'mixed']))}",
                f"- Signal: {p.get('signal', '')}",
                "- Safe validation: review code/configuration or use an approved staging environment with synthetic test data.",
                f"- Detection ideas: {detection}",
                f"- Remediation: {remediation}",
                f"- Confidence: {p.get('confidence', 'unreviewed')} ({p.get('review_status', 'unreviewed')})",
                f"- Source: {p.get('source', 'No source recorded')}"
                + (f" - {p['source_url']}" if p.get("source_url") else ""),
            ])
        else:
            block = (f"[{i}] {p.get('vuln_class', '?')}  "
                     f"[{p.get('category', 'misc')}]  ({p.get('phase', '')})  "
                     f"formats={','.join(p.get('ctf_formats', ['jeopardy', 'mixed']))}  "
                     f"score={score:.3f}\n"
                     f"    signal: {p.get('signal', '')}\n")
            if cues:
                block += f"    cues: {cues}\n"
            block += (f"    confidence: {p.get('confidence', 'unreviewed')} "
                      f"({p.get('review_status', 'unreviewed')})\n")
            if p.get("source"):
                block += f"    source: {p['source']}"
                if p.get("source_url"):
                    block += f" - {p['source_url']}"
                block += "\n"
            tools = ", ".join(p.get("tools", []) or [])
            block += (f"    test: {p.get('how_to_test', '')}\n"
                      f"    exploit: {p.get('exploit', '')}\n")
            if p.get("payoff"):
                block += f"    payoff: {p.get('payoff', '')}\n"
            if tools:
                block += f"    tools: {tools}\n"
            lines.append(block)
    return "\n".join(lines)


TOOLS = [{
    "name": "search_methodology",
    "description": (
        "Search a cross-category CTF methodology KB covering Jeopardy, Attack-Defense, and "
        "Mixed competition formats. CTF mode is for challenge environments. "
        "Authorized-assessment mode requires an explicit authorization assertion and target "
        "inside the operator-configured allowlist, and returns a report with safe evidence "
        "notes, detection ideas, remediation, and source/confidence metadata."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "What you observe or want to exploit (e.g. 'numeric id in URL returns other users data', 'writable script run by root as cron', 'kerberos SPN service account')."},
            "limit": {"type": "integer", "description": "Max cards (1-20, default 6).", "default": 6},
            "phase": {"type": "string", "description": "Optional filter: recon|foothold|privesc|lateral|post."},
            "category": {"type": "string", "description": "Optional CTF category: web|pwn|crypto|reversing|forensics|osint|misc|cloud|network|mobile|steganography|hardware|blockchain|ai_ml|wireless|ics_ot|programming."},
            "ctf_format": {"type": "string", "enum": ["jeopardy", "attack-defense", "mixed"], "description": "Optional competition format filter. Attack-Defense tags are limited to defensive, source-reviewed guidance."},
            "mode": {"type": "string", "enum": ["ctf", "authorized_assessment"], "description": "Use ctf for challenge labs. authorized_assessment requires authorized=true and a target in CTF_METHODOLOGY_ASSESSMENT_SCOPE."},
            "target": {"type": "string", "description": "Required for authorized_assessment: exact host/IP covered by the locally configured assessment scope."},
            "authorized": {"type": "boolean", "description": "Must be true to assert documented authorization for authorized_assessment mode."},
        },
        "required": ["query"],
    },
}]
_ALLOWED = {t["name"] for t in TOOLS}
SERVER_INFO = {"name": "ctf-methodology", "version": "1.0.0"}
PROTOCOL_VERSION = "2024-11-05"


def send(msg: dict):
    _OUT.write(json.dumps(msg) + "\n")
    _OUT.flush()


def reply(req_id, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    send(msg)


def handle(req: dict):
    method = req.get("method")
    req_id = req.get("id")
    is_notification = "id" not in req
    if method == "initialize":
        reply(req_id, {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO})
    elif is_notification and method and method.startswith("notifications/"):
        pass
    elif method == "ping":
        reply(req_id, {})
    elif method == "tools/list":
        reply(req_id, {"tools": TOOLS})
    elif method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        if name not in _ALLOWED:
            reply(req_id, {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True})
            return
        try:
            text = _search_methodology(params.get("arguments") or {})
            reply(req_id, {"content": [{"type": "text", "text": text}]})
        except Exception as e:  # never crash the server on one bad call
            reply(req_id, {"content": [{"type": "text", "text": f"search error: {type(e).__name__}: {e}"}], "isError": True})
    elif is_notification:
        pass
    else:
        reply(req_id, error={"code": -32601, "message": f"Method not found: {method}"})


def main():
    print("[ctf-methodology mcp] ready on stdio", file=sys.stderr, flush=True)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            handle(req)
        except Exception as e:
            print(f"[ctf-methodology mcp] handler error: {e}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
