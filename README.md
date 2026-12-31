# ctf-methodology-mcp

An MCP server that gives any AI agent one tool — **`search_methodology`** — over a bundled
collection of generalized CTF technique cards spanning web, pwn, crypto, reversing,
forensics, OSINT, networking, cloud, mobile, hardware, steganography, blockchain, AI/ML,
wireless, industrial-control simulators, programming puzzles, and miscellaneous categories.
Search can also filter cards for Jeopardy, Attack-Defense, and Mixed event formats.

Each card is `signal → vuln_class → how_to_test → exploit → payoff → tools`. The point is to
recognize and exploit a vulnerability **class** on a *new* target from what you observe during
recon — not to look up a specific box's answer.

Self-contained: no database, no server to run, no network at search time. The cards and their
Embeddings ship inside the package; a query is matched by brute-force cosine over the bundled rows
(instant).

## Install — one line

The installer installs `uv` if needed, then **finds every MCP agent on your machine**
(Claude Desktop, Claude Code, Cursor, Windsurf, OpenCode) and registers the server in each —
Linux, macOS, and Windows.

**Linux / macOS:**
```sh
curl -LsSf https://raw.githubusercontent.com/Omar-bahallou/ctf-methodology-mcp/main/install.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/Omar-bahallou/ctf-methodology-mcp/main/install.ps1 | iex
```

Restart your agent — the `search_methodology` tool appears in its tool list. Re-running is
safe; it never overwrites a config it can't read, and it preserves your other MCP servers.

Add `--skip-model` to skip optional model warm-up (the default index needs no model):
`... | sh -s -- --skip-model`.

## Search index and embedding model

The bundled index records which embedding backend created its vectors, so queries always use
the matching backend. The checked-in index uses compact deterministic lexical vectors and
does not install FastEmbed or download a 1.3 GB model. This makes the default installation
and first search lighter. If you rebuild with `fastembed` available, the index uses
**`BAAI/bge-large-en-v1.5`**; its generated launcher adds FastEmbed, and the model is fetched
when first needed. Rebuild and ship all three index files together: `cards.json`,
`vectors.npy`, and `vectors_meta.json`.

## Manual install (if you prefer)

Needs [`uv`](https://docs.astral.sh/uv/). The default lexical index needs no extra. If you
ship a semantic index, add `"--with", "fastembed"` before `"--from"` in the `uvx` args.
Add this to your agent's MCP config
(`mcpServers` key for Claude Desktop / Cursor / Windsurf):

```jsonc
{
  "mcpServers": {
    "ctf-methodology": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Omar-bahallou/ctf-methodology-mcp", "ctf-methodology-mcp"]
    }
  }
}
```

Or via a CLI:
```sh
claude   mcp add        ctf-methodology -s user  -- uvx --from git+https://github.com/Omar-bahallou/ctf-methodology-mcp ctf-methodology-mcp
opencode mcp add --global ctf-methodology        -- uvx --from git+https://github.com/Omar-bahallou/ctf-methodology-mcp ctf-methodology-mcp
```

> If your agent reports it can't find `uvx`, it isn't on the PATH the app launches with. Use
> the absolute path to `uvx` (`which uvx` / `where.exe uvx`) as `command`.

## Options
- `HTB_METHKB_EXCLUDE="cap,active"` — hide those source machines' own cards, so the tool can't
  leak the writeup of the box you're currently solving. Optional; default shows everything.
- `category` — filter a search to `web`, `pwn`, `crypto`, `reversing`, `forensics`, `osint`,
  `misc`, `cloud`, `network`, `mobile`, `steganography`, `hardware`, `blockchain`, `ai_ml`,
  `wireless`, `ics_ot`, or `programming`.
- `ctf_format` — optionally filter to `jeopardy`, `attack-defense`, or `mixed`, based on
  [CTFtime's format overview](https://ctftime.org/ctf-wtf/). Attack-Defense tags are reserved
  for defensive, source-reviewed guidance.

## Authorized assessment mode

For approved assessments, set `CTF_METHODOLOGY_ASSESSMENT_SCOPE` in the MCP server's
environment to a comma-separated allowlist of exact hostnames, IP addresses, or CIDR ranges.
Wildcard subdomains are supported as `*.example.test`. Assessment queries must set
`mode` to `authorized_assessment`, provide the in-scope `target`, and set `authorized` to
`true`. This mode returns high-level, non-invasive validation and defensive follow-up guidance;
it omits the CTF cards' test and exploit instructions. Its Markdown report includes the target,
matched local scope entry, authorization caveat, evidence-handling notes, per-reference
detection ideas, remediation, and source/confidence metadata. It describes methodology, not
confirmed findings.

The allowlist is a guardrail, not proof of legal authorization. Confirm written permission,
rules of engagement, and safety constraints independently before testing. Keep active
exploitation confined to approved CTF or lab environments.

## Verify it works
```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_methodology","arguments":{"query":"writable script run by root as cron","limit":3}}}' \
  | uvx --from git+https://github.com/Omar-bahallou/ctf-methodology-mcp ctf-methodology-mcp
```

## Adding more data later

The dataset files in `htb_methodology_mcp/` are `cards.json`, `vectors.npy`, and
`vectors_meta.json`. To add cards:

1. Copy `htb_methodology_mcp/cards.json` and append your cards. Each card is an object with
   `vuln_class` (required) and any of `signal`, `recon_cues`, `how_to_test`, `exploit`,
   `payoff`, `tools`, `phase`, `machine_name`, `source`, `source_url`, `confidence`,
   `review_status`, `detection_ideas`, `remediation`, and `ctf_formats`. (Or make a `.jsonl`,
   one card per line.)
2. Re-embed and rewrite the three index files:
   ```sh
   uv run --with fastembed --with numpy python scripts/build_vectors.py my_cards.json
   ```
3. Commit & push (or re-run the installer) and everyone who installs gets the new data.

No Qdrant or separate search service is needed; regenerate the three bundled files.

Cards marked `source-reviewed` must include an HTTPS source URL. `confidence` is the
project's qualitative estimate (`high`, `medium`, or `low`), not a claim of peer review or
guaranteed correctness. Existing cards without recorded citations are labeled `unreviewed`
when the index is rebuilt; review and source them before treating them as verified guidance.

