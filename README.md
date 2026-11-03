# MCP Security Audit — Sample Report

This is a documentation-only security review by Sean McDonnell (NextEleven Studios) of the three official MCP reference servers — `filesystem`, `fetch`, and `git` — from the `modelcontextprotocol/servers` repository, dated November 3, 2026. The review is based solely on the servers' own public documentation; nothing was scanned, run, or probed. Its spine finding: none of the three servers documents any per-action human approval step, and none documents an audit log of tool calls. Each server enforces a boundary set once at launch — inside that boundary, every call runs, and no record is kept. The findings, rated Critical through Low with evidence links, are in the full report.

**Full report: [sample-mcp-audit.md](sample-mcp-audit.md)**

## Work with NextEleven

The sample above points this method at three public servers. The paid work points it at yours — the MCP servers in your client and agent configurations, their tool surfaces, permission scopes, approval story, and evidence trail, including the cross-server composition risks.

- **MCP Security Audit — from $499**, one-time. A written report in the same format as the sample: findings rated by severity, each with evidence and a specific fix.
- **Audit + Remediation — from $1,749**, one-time. The audit, plus the fixes implemented: configs re-scoped, dangerous defaults closed, gating placed in front of write tools, and a re-review of the changed setup.
- **Monitoring — from $299/month.** Recurring re-checks of your MCP configurations against the audited baseline, with a written delta report each cycle.

Contact: hello@nexteleven.tech · [nexteleven.tech](https://nexteleven.tech)

NextEleven Studios LLC — Mansfield, Texas
