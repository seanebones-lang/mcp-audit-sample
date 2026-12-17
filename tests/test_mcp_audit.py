"""Tests for mcp_audit. Run: python3 -m unittest discover -s tests -v"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import mcp_audit as audit  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def codes(findings):
    return [f.code for f in findings]


def audit_servers(servers):
    findings, names = audit.audit_config({"mcpServers": servers}, "test.json")
    return findings, names


class SecretTests(unittest.TestCase):
    def test_hardcoded_key_in_env_is_critical_and_redacted(self):
        findings, _ = audit_servers({
            "s": {"command": "node", "args": ["s.js"], "timeout": 5,
                  "env": {"OPENAI_API_KEY": "sk-FAKEFAKEFAKEFAKEFAKE1234"}}})
        hits = [f for f in findings if f.code == "MCP001"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "critical")
        self.assertNotIn("FAKEFAKE", hits[0].detail)
        self.assertIn("sk-F", hits[0].detail)

    def test_env_reference_and_placeholder_not_flagged(self):
        findings, _ = audit_servers({
            "s": {"command": "node", "args": ["s.js"], "timeout": 5,
                  "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}",
                          "OTHER_TOKEN": "your-token-here"}}})
        self.assertNotIn("MCP001", codes(findings))

    def test_secret_in_args_flagged(self):
        findings, _ = audit_servers({
            "s": {"command": "node", "timeout": 5,
                  "args": ["s.js", "--key", "ghp_FAKEFAKEFAKEFAKEFAKEFAKE123456"]}})
        self.assertIn("MCP001", codes(findings))

    def test_generic_secret_name_literal_flagged_high(self):
        findings, _ = audit_servers({
            "s": {"command": "node", "args": ["s.js"], "timeout": 5,
                  "env": {"MY_SERVICE_PASSWORD": "hunter2hunter2hunter2"}}})
        hits = [f for f in findings if f.code == "MCP001"]
        self.assertEqual(hits[0].severity, "high")
        self.assertNotIn("hunter2hunter2", hits[0].detail)


class RemoteTests(unittest.TestCase):
    def test_plaintext_http_remote_is_high(self):
        findings, _ = audit_servers({"r": {"url": "http://mcp.example.com/sse",
                                           "timeout": 5}})
        hits = [f for f in findings if f.code == "MCP002"]
        self.assertEqual(hits[0].severity, "high")

    def test_https_without_auth_is_medium(self):
        findings, _ = audit_servers({"r": {"url": "https://mcp.example.com/sse",
                                           "timeout": 5}})
        hits = [f for f in findings if f.code == "MCP002"]
        self.assertEqual(hits[0].severity, "medium")

    def test_https_with_auth_header_and_localhost_http_ok(self):
        findings, _ = audit_servers({
            "r": {"url": "https://mcp.example.com/sse", "timeout": 5,
                  "headers": {"Authorization": "Bearer ${TOKEN}"}},
            "local": {"url": "http://localhost:8080/sse", "timeout": 5,
                      "headers": {"Authorization": "Bearer ${TOKEN}"}}})
        self.assertNotIn("MCP002", codes(findings))


class ShellAndFilesystemTests(unittest.TestCase):
    def test_shell_command_and_metacharacters(self):
        findings, _ = audit_servers({
            "s": {"command": "bash", "timeout": 5,
                  "args": ["-c", "node s.js && rm -rf x"]}})
        self.assertGreaterEqual(codes(findings).count("MCP003"), 2)

    def test_broad_filesystem_paths(self):
        for path in ("/", "~", "/Users/example", "/home/example/", "."):
            findings, _ = audit_servers({
                "fs": {"command": "node", "timeout": 5, "args": ["fs.js", path]}})
            self.assertIn("MCP004", codes(findings), path)

    def test_scoped_project_path_ok(self):
        findings, _ = audit_servers({
            "fs": {"command": "node", "timeout": 5,
                   "args": ["fs.js", "/Users/example/projects/app"]}})
        self.assertNotIn("MCP004", codes(findings))


class PinningTests(unittest.TestCase):
    def test_unpinned_npx_scoped_and_unscoped(self):
        for pkg in ("@modelcontextprotocol/server-filesystem", "some-server",
                    "some-server@latest"):
            findings, _ = audit_servers({
                "s": {"command": "npx", "timeout": 5, "args": ["-y", pkg]}})
            self.assertIn("MCP005", codes(findings), pkg)

    def test_pinned_npx_ok(self):
        findings, _ = audit_servers({
            "s": {"command": "npx", "timeout": 5,
                  "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.3.28"]}})
        self.assertNotIn("MCP005", codes(findings))

    def test_unpinned_uvx_and_docker(self):
        findings, _ = audit_servers({
            "a": {"command": "uvx", "timeout": 5, "args": ["some-server"]},
            "b": {"command": "docker", "timeout": 5,
                  "args": ["run", "-i", "example/mcp-server:latest"]}})
        self.assertEqual(codes(findings).count("MCP005"), 2)


class PermissionTests(unittest.TestCase):
    def test_write_hint_and_destructive_hint(self):
        findings, _ = audit_servers({
            "a": {"command": "node", "timeout": 5, "args": ["s.js", "--allow-write"]},
            "b": {"command": "node", "timeout": 5, "args": ["s.js"],
                  "tools": [{"name": "wipe", "destructiveHint": True}]}})
        self.assertEqual(codes(findings).count("MCP006"), 2)

    def test_auto_approve_star_is_high(self):
        findings, _ = audit_servers({
            "s": {"command": "node", "timeout": 5, "args": ["s.js"],
                  "autoApprove": ["*"]}})
        hits = [f for f in findings if f.code == "MCP007"]
        self.assertEqual(hits[0].severity, "high")

    def test_missing_timeout_is_info_present_timeout_ok(self):
        findings, _ = audit_servers({
            "a": {"command": "node", "args": ["s.js"]},
            "b": {"command": "node", "args": ["s.js"], "timeout": 30}})
        hits = [f for f in findings if f.code == "MCP008"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].server, "a")
        self.assertEqual(hits[0].severity, "info")


class ParsingAndDiscoveryTests(unittest.TestCase):
    def test_vscode_servers_key_and_disabled_skipped(self):
        findings, names = audit.audit_config(
            {"servers": {"off": {"command": "bash", "disabled": True}}}, "t.json")
        self.assertEqual(names, ["off"])
        self.assertEqual(findings, [])

    def test_no_servers_low_finding(self):
        findings, names = audit.audit_config({"other": 1}, "t.json")
        self.assertEqual(names, [])
        self.assertEqual(findings[0].code, "MCP000")

    def test_invalid_json_reported(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text("{not json", encoding="utf-8")
            report, findings = audit.audit_file(p)
        self.assertIsNotNone(report.error)
        self.assertEqual(findings[0].severity, "high")

    def test_jsonc_comments_and_trailing_comma_tolerated(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mcp.json"
            p.write_text('{\n// comment\n"mcpServers": {"s": '
                         '{"command": "node", "args": ["s.js"], "timeout": 5,},},}',
                         encoding="utf-8")
            report, findings = audit.audit_file(p)
        self.assertIsNone(report.error)
        self.assertEqual(report.servers, ["s"])

    def test_discover_directory_and_standard_paths(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / ".cursor").mkdir()
            (Path(td) / ".cursor" / "mcp.json").write_text("{}", encoding="utf-8")
            found = audit.discover([td])
        self.assertEqual(len(found), 1)
        user_paths = [str(p) for p in audit.user_config_paths(
            home=Path("/home/example"), environ={"APPDATA": "/appdata"})]
        self.assertTrue(any("claude_desktop_config.json" in p for p in user_paths))
        self.assertTrue(any(".cursor" in p for p in user_paths))
        self.assertTrue(any("windsurf" in p for p in user_paths))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = audit.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_leaky_fixture_exits_1_and_redacts(self):
        code, out, _ = self.run_cli([str(ROOT / "examples" / "leaky.json")])
        self.assertEqual(code, 1)
        self.assertNotIn("FAKEFAKEFAKE", out)
        for code_name in ("MCP001", "MCP002", "MCP003", "MCP004",
                          "MCP005", "MCP006", "MCP007"):
            self.assertIn(code_name, out)

    def test_clean_fixture_exits_0(self):
        code, out, _ = self.run_cli([str(ROOT / "examples" / "clean.json")])
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_json_output_parseable_and_redacted(self):
        code, out, _ = self.run_cli(["--json", str(ROOT / "examples" / "leaky.json")])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertGreater(data["summary"]["critical"], 0)
        self.assertNotIn("FAKEFAKEFAKE", out)

    def test_fail_on_never_and_missing_file(self):
        code, _, _ = self.run_cli(["--fail-on", "never",
                                   str(ROOT / "examples" / "leaky.json")])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli(["/nonexistent/definitely/missing.json"])
        self.assertEqual(code, 2)

    def test_no_network_imports(self):
        source = (ROOT / "mcp_audit.py").read_text(encoding="utf-8")
        for banned in ("import socket", "import urllib", "import requests",
                       "http.client", "subprocess"):
            self.assertNotIn(banned, source)


if __name__ == "__main__":
    unittest.main()
