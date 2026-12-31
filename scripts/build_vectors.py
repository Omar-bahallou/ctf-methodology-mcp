#!/usr/bin/env python3
"""Rebuild the bundled search index from your own CTF cards — this is how you add more data.

Input is a `.jsonl` (one card per line) OR a `.json` array of cards. Per card:
  vuln_class (required), signal, recon_cues[], how_to_test, exploit, payoff,
  tools[], phase, machine_name  (machine_name is only a source tag for exclude-self).

To extend the shipped set: copy htb_methodology_mcp/cards.json, append your cards, then:
  uv run --with fastembed --with numpy python scripts/build_vectors.py my_cards.json
It rewrites cards.json, vectors.npy, and vectors_meta.json. Index metadata ensures queries
use the same embedding backend used to build the vectors.
"""
import json
import hashlib
import re
import sys
from pathlib import Path

import numpy as np

try:
    from fastembed import TextEmbedding
except ImportError:
    TextEmbedding = None

OUT = Path(__file__).resolve().parent.parent / "htb_methodology_mcp"
FIELDS = ("machine_name", "category", "vuln_class", "phase", "signal", "recon_cues", "how_to_test",
          "exploit", "payoff", "tools", "source", "source_url", "confidence", "review_status",
          "detection_ideas", "remediation", "ctf_formats")
CARD_DEFAULTS = {"ctf_formats": ["jeopardy", "mixed"]}
CTF_FORMATS = {"jeopardy", "attack-defense", "mixed"}
PROVENANCE_DEFAULTS = {
    "source": "Legacy project seed; no external source recorded",
    "source_url": "",
    "confidence": "unreviewed",
    "review_status": "unreviewed",
}


def embed_text(c: dict) -> str:  # must match backend/index_methkb.card_embed_text
    parts = [c.get("category", ""), c.get("vuln_class", "")]
    if c.get("signal"):
        parts.append(f"Signal: {c['signal']}")
    if c.get("recon_cues"):
        cues = c["recon_cues"]
        parts.append("Cues: " + ("; ".join(cues) if isinstance(cues, list) else str(cues)))
    if c.get("how_to_test"):
        parts.append(f"Test: {c['how_to_test']}")
    if c.get("exploit"):
        parts.append(f"Exploit: {c['exploit']}")
    if c.get("payoff"):
        parts.append(f"Payoff: {c['payoff']}")
    return "\n".join(p for p in parts if p)


def load_cards(src: Path) -> list:
    raw = src.read_text(encoding="utf-8").strip()
    try:
        data = json.loads(raw)                       # a .json array
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        return [json.loads(ln) for ln in raw.splitlines() if ln.strip()]  # .jsonl


def hash_embed(text: str) -> np.ndarray:
    """Create a deterministic offline vector for environments without fastembed."""
    dimension = 1024
    v = np.zeros(dimension, dtype=np.float32)
    words = re.findall(r"[a-z0-9_]+", text.lower())
    for word in words:
        terms = [word] if len(word) < 3 else [word] + [
            word[i:i+3] for i in range(len(word) - 2)
        ]
        for term in terms:
            digest = hashlib.sha256(term.encode("utf-8")).digest()
            bucket = int.from_bytes(digest[:4], "little") % dimension
            sign = 1.0 if digest[4] & 1 else -1.0
            v[bucket] += sign
    return v


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: build_vectors.py <cards.json | cards.jsonl>")
    cards, texts = [], []
    for c in load_cards(Path(sys.argv[1])):
        if not c.get("vuln_class"):
            continue
        card = {
            k: c.get(k, PROVENANCE_DEFAULTS.get(
                k, CARD_DEFAULTS.get(k, [] if k in ("recon_cues", "tools") else "")
            ))
            for k in FIELDS
        }
        if not isinstance(card["ctf_formats"], list) or not set(card["ctf_formats"]) <= CTF_FORMATS:
            sys.exit(f"invalid CTF format tags on {card['vuln_class']!r}: {card['ctf_formats']!r}")
        if card["confidence"] not in ("high", "medium", "low", "unreviewed"):
            sys.exit(f"invalid confidence on {card['vuln_class']!r}: {card['confidence']!r}")
        if card["review_status"] not in ("source-reviewed", "unreviewed"):
            sys.exit(f"invalid review status on {card['vuln_class']!r}: {card['review_status']!r}")
        if card["review_status"] == "source-reviewed":
            if card["confidence"] == "unreviewed" or not card["source"]:
                sys.exit(f"source-reviewed card {card['vuln_class']!r} needs a source and confidence")
            if not isinstance(card["source_url"], str) or not card["source_url"].startswith("https://"):
                sys.exit(f"source-reviewed card {card['vuln_class']!r} needs an HTTPS source URL")
            if not card["detection_ideas"] or not card["remediation"]:
                sys.exit(f"source-reviewed card {card['vuln_class']!r} needs detection and remediation guidance")
        cards.append(card)
        texts.append(embed_text(c))
    if not cards:
        sys.exit("no cards with a 'vuln_class' found")
    if TextEmbedding is not None:
        print(f"{len(cards)} cards; embedding with bge-large (CPU, downloads once)...")
        vecs = np.array(list(TextEmbedding("BAAI/bge-large-en-v1.5").embed(texts, batch_size=16)), dtype=np.float32)
        backend = "fastembed-bge-large-en-v1.5"
    else:
        print(f"{len(cards)} cards; fastembed unavailable, using offline lexical vectors...")
        vecs = np.array([hash_embed(text) for text in texts], dtype=np.float32)
        backend = "hash-ngram-v1"
    vecs /= np.linalg.norm(vecs, axis=1, keepdims=True) + 1e-12  # unit-norm -> dot == cosine
    np.save(OUT / "vectors.npy", vecs)
    (OUT / "cards.json").write_text(json.dumps(cards), encoding="utf-8")
    (OUT / "vectors_meta.json").write_text(
        json.dumps({"backend": backend}, indent=2), encoding="utf-8"
    )
    print(f"wrote cards.json, vectors.npy {vecs.shape}, and vectors_meta.json ({backend})")


if __name__ == "__main__":
    main()
