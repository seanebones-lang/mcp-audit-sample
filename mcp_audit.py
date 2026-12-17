#!/usr/bin/env python3
"""mcp-audit — free, local, static audit of MCP client config files.

Scans MCP (Model Context Protocol) server configuration for common
spend/security leaks: hardcoded secrets, unauthenticated remote servers,
shell-injection surface, overly broad filesystem access, unpinned
packages, write/destructive tool hints, auto-approve-everything settings,
and missing timeouts.

Pure standard library. No dependencies. Never makes a network request,
never executes the commands it finds, and redacts secrets in its output
(prefix only).

Usage:
    python3 mcp_audit.py                 # discover standard config paths
    python3 mcp_audit.py path/to/.mcp.json [more paths or dirs ...]
    python3 mcp_audit.py --json .mcp.json
    python3 mcp_audit.py --fail-on medium .mcp.json

Exit codes:
    0  no findings at or above the --fail-on threshold (default: high)
    1  findings at or above the threshold
    2  usage error, or no config file found / readable

This is a static config audit, not a penetration test. It cannot see
what a server actually does at runtime, whether a key is still valid,
or what your provider-side spend caps are.

Part of NextEleven's MCP security work. For a written, human-reviewed
48-hour AI Spend-Leak Review ($499 flat), see https://nexteleven.dev/security
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

__version__ = "1.0.0"

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    file: str
    server: str
    detail: str
    fix: str


@dataclass
class FileReport:
    file: str
    servers: list = field(default_factory=list)
    error: str | None = None


# ---------------------------------------------------------------------------
# Secret detection / redaction
# ---------------------------------------------------------------------------

# Well-known credential shapes. Order matters only for the label.
SECRET_PATTERNS = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}")),
    ("OpenAI-style API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{16,}")),
    ("GitHub token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("GitHub fine-grained token", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("AWS access key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{20,}")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("Stripe secret key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Bearer token", re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{16,}", re.IGNORECASE)),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{8,}")),
]

SECRET_NAME_RE = re.compile(
    r"(api[_-]?key|access[_-]?key|secret|token|password|passwd|credential|"
    r"private[_-]?key|auth)", re.IGNORECASE,
)

PLACEHOLDER_RE = re.compile(
    r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|your[-_ ].*|.*[-_ ]here|"
    r"x{3,}|\*{3,}|\.{3,}|example.*|placeholder.*|changeme.*|"
    r"insert[-_ ].*|replace[-_ ].*|todo.*|none|null|true|false)$",
    re.IGNORECASE,
)


def redact(value: str) -> str:
    """Show a short prefix only — never the secret itself."""
    value = value.strip()
    if len(value) <= 4:
        return "****"
    return value[:4] + "…[redacted, %d chars]" % len(value)


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_RE.match(value.strip()))


def find_secret(value: str):
    """Return (label, matched_text) for a known credential shape, else None."""
    for label, pattern in SECRET_PATTERNS:
        m = pattern.search(value)
        if m:
            return label, m.group(0)
    return None


# ---------------------------------------------------------------------------
# Config discovery
# ---------------------------------------------------------------------------

# Project-relative config locations checked in the current directory
# (and in any directory passed on the command line).
PROJECT_CONFIGS = [
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".windsurf/mcp.json",
    ".codeium/windsurf/mcp_config.json",
]


def user_config_paths(home: Path | None = None, environ=None) -> list[Path]:
    """Standard per-user MCP config locations across clients/OSes."""
    home = home or Path.home()
    environ = os.environ if environ is None else environ
    paths = [
        # Claude Desktop (macOS / Linux / Windows)
        home / "Library/Application Support/Claude/claude_desktop_config.json",
        home / ".config/Claude/claude_desktop_config.json",
        # Claude Code (user scope)
        home / ".claude.json",
        # Cursor
        home / ".cursor/mcp.json",
        # Windsurf
        home / ".codeium/windsurf/mcp_config.json",
        # VS Code (user scope, macOS / Linux)
        home / "Library/Application Support/Code/User/mcp.json",
        home / ".config/Code/User/mcp.json",
        # Zed
        home / ".config/zed/settings.json",
    ]
    appdata = environ.get("APPDATA")
    if appdata:
        paths.append(Path(appdata) / "Claude/claude_desktop_config.json")
        paths.append(Path(appdata) / "Code/User/mcp.json")
    return paths


def discover(paths: list[str]) -> list[Path]:
    """Resolve CLI path args (files or dirs), or discover standard paths."""
    found: list[Path] = []
    seen: set[str] = set()

    def add(p: Path):
        key = str(p)
        if key not in seen and p.is_file():
            seen.add(key)
            found.append(p)

    if paths:
        for raw in paths:
            p = Path(raw).expanduser()
            if p.is_dir():
                for rel in PROJECT_CONFIGS:
                    add(p / rel)
            else:
                # Explicit file: keep even if missing, so the caller can
                # report it instead of silently scanning nothing.
                key = str(p)
                if key not in seen:
                    seen.add(key)
                    found.append(p)
        return found

    for rel in PROJECT_CONFIGS:
        add(Path.cwd() / rel)
    for p in user_config_paths():
        add(p)
    return found


# ---------------------------------------------------------------------------
# Config parsing
# ---------------------------------------------------------------------------

SERVER_KEYS = ("mcpServers", "servers", "context_servers")


def extract_servers(data) -> dict:
    """Return {server_name: config_dict} from any known config shape."""
    if not isinstance(data, dict):
        return {}
    for key in SERVER_KEYS:
        servers = data.get(key)
        if isinstance(servers, dict) and servers:
            return {str(k): v if isinstance(v, dict) else {} for k, v in servers.items()}
    # A bare {name: {command...}} mapping is also seen in the wild.
    if data and all(isinstance(v, dict) and ("command" in v or "url" in v or "serverUrl" in v)
                    for v in data.values()):
        return {str(k): v for k, v in data.items()}
    return {}


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell",
                  "powershell.exe", "pwsh", "pwsh.exe"}
SHELL_META_RE = re.compile(r"(;|&&|\|\||\||`|\$\(|>\s*/|<\s*\()")
BROAD_PATHS = {"/", "~", "$HOME", "${HOME}", ".", "..", "*", "/Users", "/home",
               "/root", "C:\\", "C:/", "%USERPROFILE%"}
WRITE_HINT_RE = re.compile(
    r"(--allow[-_]write|--write|--read[-_]write|--allow[-_]delete|"
    r"allow[_-]?write\s*[:=]\s*true|read[_-]?only\s*[:=]\s*false|"
    r"destructive|delete[_-]?file|write[_-]?file|execute[_-]?command|"
    r"run[_-]?shell|shell[_-]?exec)", re.IGNORECASE,
)
TIMEOUT_KEYS = ("timeout", "timeoutMs", "timeout_ms", "requestTimeout",
                "requestTimeoutMs", "startupTimeout", "startup_timeout_sec")


def _strings(value):
    """Yield every string in a nested config value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def _add(findings, code, severity, title, file, server, detail, fix):
    findings.append(Finding(code, severity, title, file, server, detail, fix))


def check_secrets(findings, file, server, cfg):
    """MCP001 — hardcoded secrets in env / args / headers / URL."""
    # env vars with secret-looking names holding literal values
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    for name, value in env.items():
        if not isinstance(value, str) or not value.strip() or is_placeholder(value):
            continue
        hit = find_secret(value)
        if hit:
            label, matched = hit
            _add(findings, "MCP001", "critical", "Hardcoded secret in env",
                 file, server,
                 f"env {name} contains a literal {label} ({redact(matched)}). "
                 "Anyone who can read this config — a repo clone, a backup, "
                 "another local process — holds the key, and the spend is yours.",
                 "Move it to your OS keychain / a secrets manager, reference it "
                 "as ${VAR} so the client injects it at launch, and rotate the "
                 "exposed key. Set a provider-side spend cap.")
        elif SECRET_NAME_RE.search(str(name)) and len(value.strip()) >= 12:
            _add(findings, "MCP001", "high", "Likely hardcoded secret in env",
                 file, server,
                 f"env {name} is set to a literal value ({redact(value)}) "
                 "instead of a ${VAR} reference.",
                 "Reference it as ${VAR} from your environment or keychain, "
                 "rotate it if this file was ever shared or committed, and "
                 "cap spend at the provider.")

    # args / headers / url carrying a known credential shape
    for where in ("args", "headers", "url", "serverUrl", "command"):
        for text in _strings(cfg.get(where)):
            hit = find_secret(text)
            if hit:
                label, matched = hit
                _add(findings, "MCP001", "critical",
                     f"Hardcoded secret in {where}", file, server,
                     f"{where} contains a literal {label} ({redact(matched)}). "
                     "Command-line arguments are also visible to other local "
                     "processes via the process list.",
                     "Pass secrets via env ${VAR} references or headers injected "
                     "at launch, never as literal args/URL text. Rotate the key.")


def check_remote(findings, file, server, cfg):
    """MCP002 — unauthenticated / plaintext remote servers."""
    url = cfg.get("url") or cfg.get("serverUrl") or ""
    if not isinstance(url, str) or not url:
        return
    headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
    has_auth = any(SECRET_NAME_RE.search(str(k)) for k in headers) or bool(
        cfg.get("auth") or cfg.get("oauth") or cfg.get("bearerTokenEnvVar"))
    if url.lower().startswith("http://") and not re.match(
            r"http://(localhost|127\.0\.0\.1|\[::1\])\b", url, re.IGNORECASE):
        _add(findings, "MCP002", "high", "Remote server over plaintext HTTP",
             file, server,
             f"Server URL {url.split('?')[0]} is http:// — tool calls, results, "
             "and any credentials travel unencrypted and can be altered in transit.",
             "Use the https:// endpoint. If the provider only offers http, "
             "do not send it credentials or private data.")
    elif url.lower().startswith("https://") and not has_auth:
        _add(findings, "MCP002", "medium", "Remote server with no auth configured",
             file, server,
             f"Server URL {url.split('?')[0]} has no Authorization header, "
             "auth block, or token env reference in this config. Some public "
             "servers are intentionally open; if this one can read or write "
             "your data, anyone who finds the endpoint may be able to use it "
             "on your account or quota.",
             "Confirm the endpoint is meant to be public. Otherwise add auth "
             "(header injected from ${VAR}, or OAuth) and check who else can "
             "reach it.")


def check_shell(findings, file, server, cfg):
    """MCP003 — shell command-injection surface."""
    command = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
    args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
    base = os.path.basename(command).lower() if command else ""
    if base in SHELL_COMMANDS:
        _add(findings, "MCP003", "high", "Server launched through a shell",
             file, server,
             f"command is {command!r}. A shell wrapper means anything that can "
             "influence the arguments — including prompt-injected tool output — "
             "is one metacharacter away from arbitrary command execution as you.",
             "Launch the server binary directly (command + args array, no "
             "shell). If a shell is unavoidable, hardcode the full command "
             "string and never interpolate untrusted text into it.")
    if command and " " in command.strip():
        _add(findings, "MCP003", "medium", "Command contains spaces",
             file, server,
             f"command {command!r} looks like a full shell line, not a binary "
             "path. Some clients pass this to a shell.",
             "Split it: command = binary, args = [each argument separately].")
    for arg in args:
        if isinstance(arg, str) and SHELL_META_RE.search(arg):
            _add(findings, "MCP003", "medium", "Shell metacharacters in args",
                 file, server,
                 f"An argument contains shell metacharacters ({redact(arg) if find_secret(arg) else arg[:80]!r}). "
                 "Harmless if the client execs directly; an injection surface "
                 "if anything downstream runs it through a shell.",
                 "Remove shell syntax from args, or confirm the client never "
                 "invokes a shell for this server.")
            break


def check_filesystem(findings, file, server, cfg):
    """MCP004 — overly broad filesystem access."""
    args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
    for arg in args:
        if not isinstance(arg, str):
            continue
        cleaned = arg.strip().rstrip("/") or "/"
        if arg.strip() in BROAD_PATHS or cleaned in BROAD_PATHS or \
                re.match(r"^/(Users|home)/[^/]+/?$", arg.strip()):
            _add(findings, "MCP004", "high", "Overly broad filesystem access",
                 file, server,
                 f"Argument {arg!r} grants access to a whole home directory, "
                 "filesystem root, or the current directory tree. A "
                 "prompt-injected agent with write access there can read keys "
                 "and modify configs far beyond the task.",
                 "Scope the server to the smallest project directory it needs, "
                 "read-only if the client/server supports it. Never grant ~ or /.")


def _is_pinned_npm(pkg: str) -> bool:
    # @scope/name@1.2.3 or name@1.2.3; a leading @ is the scope, not a pin.
    if pkg.startswith("@"):
        rest = pkg[1:]
        return "@" in rest and not rest.rsplit("@", 1)[1] in ("", "latest")
    return "@" in pkg and pkg.rsplit("@", 1)[1] not in ("", "latest")


def check_unpinned(findings, file, server, cfg):
    """MCP005 — unpinned npx/uvx/docker packages (supply-chain drift)."""
    command = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
    args = [a for a in cfg.get("args", []) if isinstance(a, str)] \
        if isinstance(cfg.get("args"), list) else []
    base = os.path.basename(command).lower()
    positional = [a for a in args if not a.startswith("-")]

    if base in ("npx", "bunx", "pnpm") and positional:
        pkg = positional[-1] if base == "pnpm" else positional[0]
        if not _is_pinned_npm(pkg):
            _add(findings, "MCP005", "medium", "Unpinned package fetched at launch",
                 file, server,
                 f"{base} runs {pkg!r} with no pinned version. Every launch "
                 "can silently pull new code — a compromised or typosquatted "
                 "release runs with this server's permissions and your keys.",
                 f"Pin an exact version you have reviewed, e.g. {pkg}@<version>, "
                 "and update deliberately.")
    elif base in ("uvx", "pipx") and positional:
        pkg = positional[0]
        if "==" not in pkg and "@" not in pkg:
            _add(findings, "MCP005", "medium", "Unpinned package fetched at launch",
                 file, server,
                 f"{base} runs {pkg!r} with no pinned version. Every launch "
                 "can silently pull new code with this server's permissions.",
                 f"Pin an exact version, e.g. {pkg}==<version>, and update "
                 "deliberately.")
    elif base == "docker" and "run" in args:
        images = [a for a in positional if a != "run"]
        if images:
            image = images[-1]
            tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
            if not tag or tag == "latest":
                _add(findings, "MCP005", "medium", "Unpinned Docker image",
                     file, server,
                     f"docker runs {image!r} with no pinned tag/digest. The "
                     "image can change under you between launches.",
                     "Pin an exact tag or, better, a sha256 digest you reviewed.")


def check_write_hints(findings, file, server, cfg):
    """MCP006 — write/destructive capability hints in the config."""
    haystacks = []
    for where in ("args", "env"):
        haystacks.extend(_strings(cfg.get(where)))
    # Structured tool annotations some clients store in config.
    haystacks.extend(_strings(cfg.get("tools")))
    haystacks.extend(_strings(cfg.get("toolHints")))
    raw = json.dumps(cfg)
    if re.search(r'"destructiveHint"\s*:\s*true', raw) or \
            re.search(r'"readOnlyHint"\s*:\s*false', raw):
        _add(findings, "MCP006", "medium", "Destructive/write tool hints present",
             file, server,
             "Config declares tools with destructiveHint=true or "
             "readOnlyHint=false. Those tools can change or delete data; "
             "prompt injection aims straight at them.",
             "Keep human approval on for destructive tools, scope their "
             "access, and keep backups of anything they can reach.")
        return
    for text in haystacks:
        if WRITE_HINT_RE.search(text):
            shown = redact(text) if find_secret(text) else text[:80]
            _add(findings, "MCP006", "medium", "Write/destructive capability hint",
                 file, server,
                 f"Config mentions {shown!r}, which suggests this server can "
                 "write, delete, or execute — not just read.",
                 "Confirm it needs that power. Prefer read-only modes, scope "
                 "paths/accounts tightly, and keep approval prompts on.")
            return


def check_auto_approve(findings, file, server, cfg):
    """MCP007 — auto-approve / always-allow everything."""
    for key in ("autoApprove", "alwaysAllow", "auto_approve", "allowedTools"):
        value = cfg.get(key)
        if value == "*" or (isinstance(value, list) and "*" in value):
            _add(findings, "MCP007", "high", "All tools auto-approved",
                 file, server,
                 f"{key} is set to '*': every tool this server offers runs "
                 "without asking you. Combined with write/destructive tools, "
                 "a single prompt injection can act immediately.",
                 "Auto-approve only specific read-only tools by name. Leave "
                 "write, delete, send, and execute tools behind a prompt.")


def check_timeout(findings, file, server, cfg):
    """MCP008 — no timeout configured (runaway-call / spend surface)."""
    if cfg.get("disabled") is True:
        return
    if not any(k in cfg for k in TIMEOUT_KEYS):
        _add(findings, "MCP008", "info", "No timeout configured",
             file, server,
             "No timeout value in this server's config. If your client "
             "supports one, a hung or looping server can hold a session — "
             "and keep a paid model/tool loop running — until you notice.",
             "If your client supports a per-server timeout, set one. "
             "Regardless, set provider-side spend caps/alerts; a config "
             "timeout is not a billing limit.")


CHECKS = (check_secrets, check_remote, check_shell, check_filesystem,
          check_unpinned, check_write_hints, check_auto_approve, check_timeout)


def audit_config(data, file_label: str) -> tuple[list[Finding], list[str]]:
    servers = extract_servers(data)
    findings: list[Finding] = []
    if not servers:
        _add(findings, "MCP000", "low", "No MCP servers found in file",
             file_label, "-",
             "No mcpServers / servers / context_servers entries were found. "
             "Either this is not an MCP config, or the servers live elsewhere.",
             "Point mcp-audit at the config your client actually loads.")
        return findings, []
    for name, cfg in servers.items():
        if cfg.get("disabled") is True:
            continue
        for check in CHECKS:
            check(findings, file_label, name, cfg)
    return findings, sorted(servers)


def audit_file(path: Path) -> tuple[FileReport, list[Finding]]:
    label = str(path)
    report = FileReport(file=label)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        report.error = f"cannot read file: {exc.strerror or exc}"
        return report, []
    try:
        # Tolerate // comments and trailing commas found in some clients'
        # JSONC configs, without pretending to be a full JSONC parser.
        stripped = re.sub(r"(?m)^\s*//.*$", "", text)
        stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
        data = json.loads(stripped)
    except json.JSONDecodeError as exc:
        report.error = f"invalid JSON: {exc.msg} (line {exc.lineno})"
        finding = Finding("MCP000", "high", "Config does not parse", label, "-",
                          f"{report.error}. A client that cannot parse its "
                          "config may fall back to defaults you did not choose.",
                          "Fix the JSON syntax, then re-run the audit.")
        return report, [finding]
    findings, servers = audit_config(data, label)
    report.servers = servers
    return report, findings


# ---------------------------------------------------------------------------
# Reporting / CLI
# ---------------------------------------------------------------------------


def summarize(findings: list[Finding]) -> dict:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return counts


def render_text(reports, findings, fail_on: str) -> str:
    lines = [f"mcp-audit {__version__} — local static MCP config audit "
             "(nothing was sent anywhere)", ""]
    for r in reports:
        if r.error:
            lines.append(f"{r.file}: ERROR — {r.error}")
        else:
            lines.append(f"{r.file}: {len(r.servers)} server(s)"
                         + (f" ({', '.join(r.servers)})" if r.servers else ""))
    lines.append("")
    if not findings:
        lines.append("No findings. That means this config passed these static "
                     "checks — not that the servers are safe at runtime.")
    order = {s: -i for i, s in enumerate(SEVERITIES)}
    for f in sorted(findings, key=lambda x: (order[x.severity], x.file, x.server, x.code)):
        lines.append(f"[{f.severity.upper()}] {f.code} {f.title} — {f.server} ({f.file})")
        lines.append(f"  {f.detail}")
        lines.append(f"  Fix: {f.fix}")
    counts = summarize(findings)
    lines.append("")
    lines.append("Summary: " + ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES))
                 + f"  (exit 1 if any finding is {fail_on} or above)")
    lines.append("")
    lines.append("Static config audit only — not a penetration test. It cannot see "
                 "runtime behavior, key validity, or provider-side spend caps.")
    lines.append("Want a human to review the whole stack — keys, uncapped spend, "
                 "over-permissioned agents — with written findings in 48 hours?")
    lines.append("AI Spend-Leak Review, $499 flat: https://nexteleven.dev/security")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Audit MCP client config files for spend/security leaks. "
                    "Local only; sends nothing anywhere.")
    parser.add_argument("paths", nargs="*",
                        help="Config files or directories to scan. "
                             "Default: discover standard client paths.")
    parser.add_argument("--json", action="store_true",
                        help="Emit machine-readable JSON (secrets still redacted).")
    parser.add_argument("--fail-on", default="high", choices=SEVERITIES + ["never"],
                        help="Lowest severity that makes the exit code 1 "
                             "(default: high).")
    parser.add_argument("--version", action="version",
                        version=f"mcp-audit {__version__}")
    args = parser.parse_args(argv)

    files = discover(args.paths)
    if not files:
        msg = ("No MCP config files found. Pass a path explicitly, e.g. "
               "python3 mcp_audit.py ~/.cursor/mcp.json")
        if args.json:
            print(json.dumps({"error": msg, "files": [], "findings": []}, indent=2))
        else:
            print(msg, file=sys.stderr)
        return 2

    reports, findings = [], []
    for path in files:
        report, file_findings = audit_file(path)
        reports.append(report)
        findings.extend(file_findings)

    if all(r.error for r in reports) and not findings:
        if args.json:
            print(json.dumps({"files": [asdict(r) for r in reports],
                              "findings": [], "summary": summarize([])}, indent=2))
        else:
            print(render_text(reports, findings, args.fail_on), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({
            "tool": "mcp-audit",
            "version": __version__,
            "files": [asdict(r) for r in reports],
            "findings": [asdict(f) for f in findings],
            "summary": summarize(findings),
            "note": "Static config audit only — not a penetration test.",
            "review": "AI Spend-Leak Review ($499 flat, written findings in "
                      "48 hours): https://nexteleven.dev/security",
        }, indent=2))
    else:
        print(render_text(reports, findings, args.fail_on))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
