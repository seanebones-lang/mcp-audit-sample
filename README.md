# mcp-audit — free MCP config spend/security leak scanner

Your MCP servers hold your API keys, your filesystem, and your spend.
This is a free, local, zero-dependency CLI that audits your MCP client
config files for the leaks that cost people money: hardcoded keys,
unauthenticated remote servers, shell wrappers, home-directory-wide
filesystem access, unpinned packages fetched fresh at every launch,
write/destructive tool hints, auto-approve-everything settings, and
missing timeouts.

It runs entirely on your machine. It makes no network requests, never
executes the commands it finds, and redacts secrets in its output
(prefix only). Pure Python standard library — nothing to install.

## Run it (one command)

```sh
git clone https://github.com/seanebones-lang/mcp-audit-sample.git
cd mcp-audit-sample
python3 mcp_audit.py            # discovers standard config paths
```

Or audit specific files/directories:

```sh
python3 mcp_audit.py ~/.cursor/mcp.json .mcp.json
python3 mcp_audit.py --json ~/.config/Claude/claude_desktop_config.json
python3 mcp_audit.py --fail-on medium .mcp.json   # stricter CI gate
```

Prefer pipx? `pipx install git+https://github.com/seanebones-lang/mcp-audit-sample.git`
then run `mcp-audit`. (Python 3.9+ either way.)

With no arguments it looks for the standard locations: project
`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, Windsurf configs,
plus per-user Claude Desktop (`claude_desktop_config.json`), Claude
Code (`~/.claude.json`), Cursor (`~/.cursor/mcp.json`), Windsurf
(`~/.codeium/windsurf/mcp_config.json`), VS Code, and Zed configs.
It understands `mcpServers`, `servers` (VS Code), and
`context_servers` (Zed) shapes.

Exit codes: `0` = no findings at/above `--fail-on` (default `high`),
`1` = findings at/above the threshold, `2` = no config found/readable.
That makes it a drop-in CI or pre-commit check.

## What it checks

| Code | Severity | Check |
| --- | --- | --- |
| MCP001 | critical/high | Hardcoded API keys/secrets in `env`, `args`, `headers`, or URLs (known key shapes for Anthropic, OpenAI, GitHub, AWS, Google, Slack, Stripe, JWTs, private keys — plus literal values under secret-looking env names). `${VAR}` references and placeholders are not flagged. |
| MCP002 | high/medium | Remote servers over plaintext `http://`, or `https://` with no auth configured. |
| MCP003 | high/medium | Servers launched through a shell (`bash -c …`), shell-line commands, shell metacharacters in args. |
| MCP004 | high | Overly broad filesystem access (`/`, `~`, a whole home directory, `.`). |
| MCP005 | medium | Unpinned `npx`/`bunx`/`uvx`/`pipx` packages or Docker images (`:latest`/no tag) fetched at launch. |
| MCP006 | medium | Write/destructive capability hints (`--allow-write`, `destructiveHint: true`, `readOnlyHint: false`, delete/execute tool names). |
| MCP007 | high | `autoApprove` / `alwaysAllow` set to `*` — every tool runs without asking. |
| MCP008 | info | No per-server timeout configured. |

Every finding explains why it matters and gives a concrete fix.

## Sample output

`python3 mcp_audit.py examples/leaky.json` (fake keys, deliberately leaky fixture):

```text
mcp-audit 1.0.0 — local static MCP config audit (nothing was sent anywhere)

examples/leaky.json: 4 server(s) (filesystem, remote-tools, shelly, writer)

[CRITICAL] MCP001 Hardcoded secret in env — filesystem (examples/leaky.json)
  env OPENAI_API_KEY contains a literal OpenAI-style API key (sk-F…[redacted, 31 chars]). Anyone who can read this config — a repo clone, a backup, another local process — holds the key, and the spend is yours.
  Fix: Move it to your OS keychain / a secrets manager, reference it as ${VAR} so the client injects it at launch, and rotate the exposed key. Set a provider-side spend cap.
[HIGH] MCP004 Overly broad filesystem access — filesystem (examples/leaky.json)
  Argument '/Users/example' grants access to a whole home directory, filesystem root, or the current directory tree. ...
[HIGH] MCP007 All tools auto-approved — filesystem (examples/leaky.json)
  ...
Summary: 2 critical, 4 high, 4 medium, 0 low, 3 info  (exit 1 if any finding is high or above)
```

`examples/clean.json` shows the same setup done right — pinned package,
scoped path, `${VAR}` secret references, authenticated HTTPS remote —
and exits `0` with no findings.

There's also a full worked example of a human-written audit in
[`sample-mcp-audit.md`](sample-mcp-audit.md) (filesystem, fetch, and git
reference servers).

## Honest limits

This is a **static config audit, not a penetration test**. It reads
config files only. It cannot see what a server actually does at
runtime, whether a key is still valid or what it can reach, your
provider-side spend caps, prompt-injection paths through tool output,
or servers configured somewhere it doesn't look. A clean run means
your config passed these checks — not that your stack is safe.
Findings like "no auth configured" and "write hint" are heuristics to
review, not proof of exposure.

## Want the whole stack reviewed by a human?

The free CLI checks config files. The paid review checks the system
around them:

**AI Spend-Leak Review — $499 flat, written findings in 48 hours.**
A focused review of your AI and agent stack: where keys are exposed,
where spend is uncapped, and where agents hold more permission than
they need. You receive written findings with evidence and a ranked
fix list. It is a review, not a penetration test.

What the paid review adds over this CLI:

- Key reach, not just key presence: what each exposed credential can
  actually access and spend, and what to rotate first.
- Provider-side spend: caps, alerts, and uncapped usage paths across
  your AI accounts — the part no config file shows.
- Agent permissions end to end: tool scopes, approval settings, and
  integration points across clients, not one config at a time.
- A ranked, written fix list with evidence, so you (or we) can work
  it in order instead of guessing which finding matters.

Details and booking: **https://nexteleven.dev/security**
(Keep passwords and API keys out of the first message.)

## Development

```sh
python3 -m unittest discover -s tests -v
```

Zero dependencies; tests use only `unittest`.

## License

MIT — see [LICENSE](LICENSE). Built by
[NextEleven](https://nexteleven.dev).
