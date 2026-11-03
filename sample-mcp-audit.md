# MCP Security Audit — Sample Report

## Three official reference servers, reviewed from public sources

**Sample report — based solely on public sources, prepared by NextEleven**

Prepared by Sean McDonnell, NextEleven Studios LLC, Mansfield, Texas
Date: November 3, 2026
Subjects: the `filesystem`, `fetch`, and `git` reference servers from the `modelcontextprotocol/servers` repository

---

## Part 1 — Scope and method

This is a documentation review. Nothing here was scanned, run, probed, or executed. I read the three servers' own public READMEs on GitHub, in full, on November 3, 2026, and I assessed what the maintainers themselves document. Every finding carries the link it came from. Anything I concluded rather than read is marked **inferred**. If a control is not in the documentation, I say "not documented" — I do not claim it does not exist in the code, because I did not audit the code. That distinction matters and I keep it throughout.

Why these three servers: they are the reference implementations. They are what developers copy first, what tutorials tell beginners to install, and what a large share of the MCP ecosystem is patterned on. Filesystem is the file-access server. Fetch is the network server. Git is the repository server. If the permission model has gaps in the official examples, those gaps get cloned everywhere.

For each server I asked the same five questions:

1. What tools does it expose?
2. What permissions do those tools imply — filesystem scope, command execution, network access, credential reach?
3. Is each action checked on its own merits, or is permission a boundary set once at launch and trusted forever after?
4. Does a human approve the actual action — the exact tool, arguments, and target — or does a human merely approve starting the server?
5. After a call runs, what evidence exists that it happened, who authorized it, and what it changed?

Severity scale, stated plainly:

- **Critical** — the default or documented configuration gives an agent write access well beyond what the owner likely believes they granted.
- **High** — real damage is possible inside the granted boundary with no per-action check, or the boundary itself can move after launch.
- **Medium** — a documented weakness, escape hatch, or missing record that becomes serious when combined with other tools or untrusted content.
- **Low** — hardening and hygiene items.

One thing before the findings, because it frames all of them: **none of the three servers documents any per-action human approval step, and none documents an audit log of tool calls.** All three enforce a boundary. Inside the boundary, every call runs. That is the ecosystem's standard design, and it is the gap this report keeps coming back to.

### Build, Fix, Insert or Pull

- **Build** — your own inventory: every MCP server in your client config, what it can reach, what it can change. You cannot gate what you have not listed.
- **Fix** — nothing in this part. Read the findings first.
- **Insert** — one question into every tool decision: "show me where this exact action was authorized."
- **Pull** — any server you cannot describe in one sentence — what it touches, what it can change. Pull it until you can.

---

## Part 2 — Findings

### 2A. Filesystem server — `@modelcontextprotocol/server-filesystem`

Source: https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md

**Tool surface (13 tools, per the README):** `read_text_file`, `read_media_file`, `read_multiple_files`, `write_file`, `edit_file`, `create_directory`, `list_directory`, `list_directory_with_sizes`, `move_file`, `search_files`, `directory_tree`, `get_file_info`, `list_allowed_directories`.

**Permissions implied:** read and write access to every file under the configured allowed directories, running with the local user's OS privileges (**inferred** — the server is a local stdio process launched as the user; the README does not state the privilege point, but nothing in it describes privilege separation either). No dedicated delete tool appears in the documented tool list. `move_file` is annotated destructive — the annotations table says why: "Deletes source file."

**FS-1 — HIGH — Standing write access, no per-action check.**
Access control is a directory list set at launch. Inside an allowed directory, the write tools run ungated. The maintainers' own tool annotations mark `write_file` destructive ("Overwrites existing files"), `edit_file` destructive and non-idempotent ("Re-applying edits can fail or double-apply"), and `move_file` destructive. Annotations are hints to the client — the README says they exist "so clients can" distinguish read-only from destructive tools. They stop nothing on the server side. So the real permission you grant is not "help me with this file." It is "change anything under this directory, at any time, for as long as this server runs." Owners routinely allow directories like a home folder, a Desktop, or a whole project tree that contains `.env` files, keys, and unrelated work. The boundary is the only control, and most people draw it wide.
Evidence: https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md (Directory Access Control; Tool annotations table)

**FS-2 — HIGH — On 2025-era clients, the client can replace the entire allow-list at runtime.**
The README documents two ways to set allowed directories: command-line arguments, and MCP Roots. About Roots it says, verbatim: "Roots notified by Client to Server, completely replace any server-side Allowed directories when provided," and a client can update them mid-session via `notifications/roots/list_changed`. Roots is deprecated as of protocol version 2026-07-28 and does not apply to 2026-07-28 connections, where command-line directories are the whole allow-list — credit where due. But on a 2025-era connection, the scope you reviewed at launch is not necessarily the scope in force an hour later. The client side of the connection — the side the model interacts with — can widen it without editing the server config you audited.
Evidence: https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md (Directory Access Control, Method 2; How It Works, step 3)

**FS-3 — MEDIUM — The maintainers document a hard-link escape from the allowed-directory check.**
Also verbatim, from the `write_file` documentation: "Allowed-directory checks are path-based: they check the name you pass, not every name the file has. A hard link is a real name of the same file… overwriting or editing it changes the content at every name, inside the allowed directories or not." The README names the realistic case itself: package managers like pnpm hard-link files into `node_modules` from a shared store. So a write that passes every check can still modify content outside the boundary. This is not a hidden flaw — the maintainers disclose it, and `get_file_info` even reports a file's hard-link count. It is still a hole in the boundary model, and almost nobody who installs this server knows it is there.
Evidence: https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md (`write_file`; `get_file_info`)

**FS-4 — MEDIUM — No documented evidence trail for tool calls.**
The README documents startup errors logged to stderr and detailed diff output returned from `edit_file` dry runs. It does not document any log of which tool calls ran, with what arguments, or what they changed. If an agent overwrites a file at 2 a.m., the record you have is the file's new content and its timestamps. Reconstruction is on you. (Stated as "not documented," per the method in Part 1 — the code may log more than the README says; an owner should not have to read source to find out.)
Evidence: https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md (full text; no logging or audit section exists)

**FS-5 — LOW — Overwrites are not crash-atomic.**
`write_file` overwrites in place, keeping the inode and permissions, and the README states: "The overwrite is not crash-atomic: a crash mid-write can leave the file partly written." Combined with FS-4, a bad write can be both partial and unexplained.
Evidence: https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md (`write_file`)

**What this server gets right** — and it gets real things right: paths are resolved and checked, and a symlink inside an allowed directory that points outside it is refused; with no allowed directories the server fails closed rather than opening up; `search_files` and `directory_tree` have timeout and entry caps so one call cannot stall the server forever; the Docker examples support read-only mounts. The engineering is competent. The model is the problem: boundary once, trust forever, no record.

### Build, Fix, Insert or Pull

- **Build** — a habit of allowing the smallest directory that does the job — one project folder, never a home directory.
- **Fix** — wide allowed directories you granted months ago and forgot. Shrink them to the project you are actually working on.
- **Insert** — hard-link awareness: before an agent edits inside `node_modules` or a shared store, check `hardLinks` with `get_file_info`.
- **Pull** — Roots-based scope changes on any client you do not fully control. If the client can rewrite the allow-list, your config review is fiction.

---

### 2B. Git server — `mcp-server-git`

Source: https://github.com/modelcontextprotocol/servers/tree/main/src/git (README read in full)

**Tool surface (12 tools, per the README):** `git_status`, `git_diff_unstaged`, `git_diff_staged`, `git_diff`, `git_show`, `git_log`, `git_branch` (read tools); `git_add`, `git_commit`, `git_reset`, `git_create_branch`, `git_checkout` (write tools).

**Permissions implied:** read access to repository contents and history, and write access to the working tree state — staging, committing, unstaging, branching, and switching branches — in whatever repositories the server can reach. Commits are created through the local git installation, which means they land under the owner's configured git identity (**inferred** — standard git behavior; the README does not discuss commit authorship, and an owner may not realize agent-made commits carry their name).

**GT-1 — CRITICAL — Launched without `--repository`, the server reads and writes any repository the process can reach, and every call picks its own target.**
The README's configuration section, under the heading "IMPORTANT," in bold: "**Without `--repository`, the server reads and writes any Git repository the server process can reach.** Each tool call names its own `repo_path`, and that holds for the tools that change a repository too (`git_add`, `git_commit`, `git_reset`, `git_create_branch`, `git_checkout`)." Read that again. The model chooses the repository per call. Every repo on the machine — work, personal, the one with the embarrassing history, the client repo under NDA — is in scope, including the write tools. And this is not a theoretical misconfiguration: several of the README's own example configurations omit the flag, including the VS Code user-configuration snippet (`"args": ["mcp-server-git"]`) and the Zed snippet. A user who copy-pastes the docs gets the unconfined version. The README does say to set `--repository` "whenever the server is used with prompts or content that are not fully trusted" — correct advice, buried under the examples that don't follow it.
Evidence: https://github.com/modelcontextprotocol/servers/tree/main/src/git (Configuration — IMPORTANT; Usage with VS Code; Usage with Zed)

**GT-2 — HIGH — Even with `--repository`, the confinement is the whole repository, not the directory you named.**
"`--repository` is the only confinement the server offers," and at startup the server walks up to the enclosing repository root: "A path inside the repository therefore allows tool calls anywhere in that repository, not only under the subdirectory given." If you point it at `repo/docs` believing you have scoped it to documentation, you have scoped it to the entire repo. Monorepo owners should read that twice.
Evidence: https://github.com/modelcontextprotocol/servers/tree/main/src/git (Configuration)

**GT-3 — HIGH — Write tools run ungated; the destructive ones are quiet.**
`git_commit` writes history. `git_checkout` switches branches and can detach HEAD. `git_reset` "unstages all staged changes" — all of them, in one call, with no confirmation step documented anywhere in the server. There is no approval flow, no dry-run requirement, no "are you sure." A confused or manipulated model can unstage a morning's work or commit a half-finished state into your history under your name (authorship **inferred**, as above), and the server will report success, because from its point of view everything worked.
Evidence: https://github.com/modelcontextprotocol/servers/tree/main/src/git (Tools: `git_reset`, `git_commit`, `git_checkout`)

**GT-4 — MEDIUM — Only commits leave evidence, and commits are the minority of what can change.**
Git history is a genuine evidence trail for `git_commit` — hash, author, message. But `git_add`, `git_reset`, `git_checkout`, and `git_create_branch` leave no comparable record of who called them or why. The README documents no tool-call log. So the actions most likely to confuse a working tree are exactly the ones you cannot reconstruct afterward.
Evidence: https://github.com/modelcontextprotocol/servers/tree/main/src/git (Tools; no logging or audit section exists in the README)

**What this server gets right:** there is no `git_push`, `git_clone`, or `git_fetch` in the documented tool list — no built-in path to publish history to a remote or pull new code in; that is a meaningful containment choice. The error handling includes flag-injection guards, and a nested repository whose git internals point outside the confinement is refused. The maintainers also self-label the server "currently in early development." The GT-1 default is the problem, and it is a documentation-and-defaults problem as much as a code problem: the dangerous configuration is the easiest one to arrive at.

### Build, Fix, Insert or Pull

- **Build** — one rule into your team docs: the git server never runs without `--repository`. No exceptions for "just testing."
- **Fix** — every existing config that launches `mcp-server-git` bare. Check your client configs today; the fix is one argument.
- **Insert** — a human review step before any agent-made commit lands on a branch you ship from. The commit is the action; approve the action, not the server.
- **Pull** — GT-1 itself: any setup where the model picks the repository per call. That is not a tool configuration, it is a standing invitation.

---

### 2C. Fetch server — `mcp-server-fetch`

Source: https://github.com/modelcontextprotocol/servers/blob/HEAD/src/fetch/README.md

**Tool surface (1 tool, 1 prompt, per the README):** the `fetch` tool — fetch a URL, return its contents as markdown (`url` required; `max_length`, `start_index`, `raw` optional) — and a `fetch` prompt that does the same from a user-initiated request.

**Permissions implied:** outbound network access to arbitrary hosts. The server's own annotation says it plainly: `openWorldHint: true` — "it only reads, and it reaches arbitrary hosts on the internet." No shell, no filesystem tools, no credential handling of its own. The risk is not what fetch does to your machine directly. The risk is what it brings back into the model's context — and what else is connected to that same model.

**FE-1 — HIGH — Arbitrary outbound fetch, and the response becomes model input.**
The model picks the URL, per call, with no domain allow-list documented anywhere in the README. The fetched page is converted to markdown and returned as tool output — which means untrusted web content enters the agent's context as text the agent will reason over and may act on. On its own, fetch is read-only. In a real client configuration it is almost never on its own: it sits next to filesystem writers and git committers, and the chain writes itself — a page says "download and run," "edit this config," "fetch this file into your project," and the agent holding the other tools complies. That chaining step is **inferred** — it is how agents behave, not a fetch feature — but the precondition is documented fact: fetch gives any web page a channel into the same context that drives every other tool you connected. This is the textbook indirect prompt-injection path, shipped as a reference server.
Evidence: https://github.com/modelcontextprotocol/servers/blob/HEAD/src/fetch/README.md (Available Tools; annotations)

**FE-2 — MEDIUM — The private-address guard is real, current, and has documented holes.**
Credit first, because the current README has improved on what many people still believe about this server: "By default the server refuses to fetch private, loopback, link-local and other non-public addresses, including cloud metadata endpoints such as `169.254.169.254`, and checks every redirect hop the same way." That is the right default. Now the holes, also from the README: the guard "does not protect against DNS rebinding between that check and the connection, and a hostname the server cannot resolve itself (one only a proxy can resolve) is not checked." And `--allow-private-ips` turns the guard off entirely — a flag an owner may set once for a dev server and forget. Two cautions for owners. First, this guard lives in the current documentation; I could not verify from public sources which released versions first shipped it, so an install pinned to an older version may not have it — the README revisions circulating in older tutorials carried the "can access local/internal IP addresses" warning without describing this guard. Check your version, not your memory of the docs. Second, a guard with a documented rebinding hole is a speed bump, not a wall, against a hostile page that knows you run this server.
Evidence: https://github.com/modelcontextprotocol/servers/blob/HEAD/src/fetch/README.md (Caution; Customization — Private addresses)

**FE-3 — MEDIUM — robots.txt is a courtesy control that the prompt path bypasses.**
"By default, the server will obey a websites robots.txt file if the request came from the model (via a tool), but not if the request was user initiated (via a prompt)," and `--ignore-robots-txt` disables the check outright. robots.txt compliance is about politeness to site owners, not security for you — but owners routinely misread its presence as a safety feature. It is not one, and on one of the two call paths it is not even applied.
Evidence: https://github.com/modelcontextprotocol/servers/blob/HEAD/src/fetch/README.md (Customization — robots.txt)

**FE-4 — LOW — Availability: the HTML extraction subprocess has no timeout.**
When Node.js is present, extraction runs Readability.js in a Node subprocess, and the README states: "The Node.js subprocess runs with no timeout, so a Node.js that hangs… stalls the tool call until the client gives up." Minor, documented, and an easy denial-of-service against your own agent session from a hostile or broken page. The `--no-readability-js` flag avoids starting Node at all.
Evidence: https://github.com/modelcontextprotocol/servers/blob/HEAD/src/fetch/README.md (Customization — HTML extraction)

**What this server gets right:** the private-address default described in FE-2, applied per redirect hop, is genuinely good and better than its reputation; the user-agent strings distinguish model-initiated ("Autonomous") from user-initiated ("User-Specified") requests, which at least makes its traffic identifiable in a server log; and its annotations are honest — `openWorldHint: true` tells you exactly what you are granting. The danger is compositional, and nobody audits the composition. That is the job.

### Build, Fix, Insert or Pull

- **Build** — a rule for your shop: fetch never shares a client session with write tools unless a gate sits between them. Reading the web and writing your disk are two different trust levels.
- **Fix** — any config running fetch with `--allow-private-ips` or `--ignore-robots-txt` set for convenience. If you set them, write down why, or unset them.
- **Insert** — version checks into your MCP maintenance: confirm your pinned fetch version actually carries the private-address guard the current README describes.
- **Pull** — the assumption that "read-only" means "safe." A read-only tool that feeds an agent holding write tools is an input to the writers. Treat it that way.

---

## Part 3 — What good looks like

The findings above share one shape: permission granted once, at launch, as a boundary — then trusted for every action after. Good looks like the opposite shape. Five properties, stated as checks you can run against any agent setup, including mine:

1. **The exact action is checked, not the tool's reputation.** "Filesystem writes" is not an action. "Overwrite `/project/.env` with these 214 bytes" is an action. A good gate evaluates the actual call — agent, tool, destination, arguments — before it runs, and denies by default when the call doesn't match an allowed pattern. A standing allow-list on a directory is a boundary. A boundary is not a check.
2. **Approval is fresh and bound to the action.** If a human approved it, they approved *this* call, with *these* arguments, shown to them before execution — not a similar call an hour ago, and not the server in general at install time. Change one argument and the approval is void. The three servers in Part 2 have no concept of this at all; in most setups the approval lives, if anywhere, in client UI habits.
3. **A denied call causes nothing.** No partial write, no staged change, no charge, no state movement of any kind. Deny means the world looks exactly as it did before the call was proposed. This sounds obvious. Systems fail it constantly — an action gets refused at the gate after some bookkeeping already moved, and the refusal itself becomes the incident.
4. **Every executed call leaves evidence.** Who proposed it, what was checked, who or what approved it, what ran, what changed, in what order — recorded where the agent cannot rewrite it. The git server's commit log is the closest thing in Part 2, and it covers a minority of its actions. "The model said it did it" is not evidence. Neither is a chat transcript.
5. **You can stop it.** A working kill path — revoke the permission, halt the agent, freeze the queue — that you have actually tested, not just read about in a feature list.

That is the architecture NextEleven builds, and I will describe it the same way I described everyone else's: factually, no adjectives doing load-bearing work. **DeadBolt** is our open-source (Apache-2.0) permission gate for AI agent tool calls — it sits between an agent and its tools and checks the exact proposed action before execution, default-deny; it is published on GitHub, the official MCP Registry, crates.io, PyPI, and a Homebrew tap, so anyone can read exactly what it does and does not do. **Mothership** is the operating layer around it: approvals, task state, and records for agent work, currently in a private self-hosted pilot. **Witness** is the provenance layer: what was observed, what was decided, what was generated, kept as an evidence record rather than a log line. I am not claiming these make an agent "safe." No tool does. I am claiming the five properties above are the test, and they are the test my own stack gets graded on first.

If your current setup passes all five, you do not need this audit. Most do not pass the first one.

### Build, Fix, Insert or Pull

- **Build** — the five checks above into your own review template. Steal them. They are worth more than any single tool in this report.
- **Fix** — the gap between "we approved the server" and "we approved the action." That gap is where your incidents are currently scheduled.
- **Insert** — evidence capture before you need it for an investigation. After the incident is the wrong time to discover your audit trail is a chat window.
- **Pull** — trust in annotations, boundaries, and "read-only" labels as if they were enforcement. They are descriptions. Enforcement is a separate thing, and you either have it or you don't.

---

## Part 4 — The offer

This sample report is the free version of the work: three public servers, public documents, findings anyone can check. The paid version points the same method at *your* stack — the servers you actually run, the configs you actually ship, the combinations nobody has reviewed as a composition.

**MCP Security Audit — $499, one-time.**
Full inventory of the MCP servers in your client and agent configurations. For each: the tool surface, the permission each tool actually implies, the scoping mechanism and whether it can move after launch, the approval story, and the evidence story — plus the cross-server composition risks, which is where the real findings usually live. You get a written report in this format: findings ranked by severity, each with evidence and a specific fix. No scanner output pasted into a template.

**Audit + Fix Bundle — $1,749, one-time.**
The audit, plus I implement the fixes: configs re-scoped and re-pinned, dangerous defaults closed, gating placed in front of the write tools, evidence capture wired up, and a re-review of the changed setup so the report you keep describes the system you actually run afterward. The audit fee is inside the bundle, not added to it.

**Monitoring — $299/month.**
Agent stacks drift. A server gets added, a flag gets set for a demo, a directory gets widened for a deadline. Monitoring is a recurring re-check of your MCP configurations against the audited baseline: what changed, what new tools appeared, what new permissions came with them — with a short written delta report each cycle and immediate flagging of the changes that reopen a closed finding.

What I am not selling you: a guarantee. Anyone who guarantees your agent stack is secure is selling you a feeling. I sell the inventory, the findings, the fixes, and the record — the same artifacts in this sample, produced for your systems, by the engineer who built DeadBolt and Mothership. The work is done by me, Sean McDonnell, not handed off.

NextEleven Studios LLC — Mansfield, Texas — nexteleven.dev/security

### Build, Fix, Insert or Pull

- **Build** — your starting move: the inventory. $499 buys the map and the ranked fix list whether or not you hire me for another hour.
- **Fix** — the bundle exists because most teams read an audit, agree with it, and change nothing. This closes that gap.
- **Insert** — monitoring when your stack changes faster than your review habit. Drift is the default; the check has to be scheduled or it does not happen.
- **Pull** — nothing. There is no fourth tier and no retainer ambush. If the audit says you're in good shape, it says so, and we're done.

---

## Appendix — Sources and limits

**Primary sources (read in full, November 3, 2026):**

- Filesystem server README — https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md
- Fetch server README — https://github.com/modelcontextprotocol/servers/blob/HEAD/src/fetch/README.md
- Git server README — https://github.com/modelcontextprotocol/servers/tree/main/src/git

**Limits of this sample, stated plainly:**

- This is a documentation review of the servers' current `main`-branch READMEs. Released versions may differ from `main`; check the docs for the version you run.
- I did not read the servers' source code for this sample and did not run any of them. Statements about runtime behavior are statements about documented behavior. In a paid audit of your stack, config files and versions are examined directly; the "not documented" items below are exactly the kind of question that process answers.
- Findings marked **inferred** are my professional conclusions from documented facts, labeled so you can weigh them differently.

**What I could not verify from public sources:**

- Whether any of the three servers writes a tool-call audit log in practice beyond what its README documents (FS-4, GT-4 are "not documented" findings, not proven absences).
- Which released version of the fetch server first shipped the private-address guard described in the current README (FE-2).
- How any specific MCP client handles tool annotations or approval prompts — that behavior lives in the client, varies by client, and is outside these three servers' documentation.
- Commit authorship behavior for the git server beyond standard git semantics (flagged **inferred** at GT-1/GT-3 — the README does not discuss it).

*Sample report — based solely on public sources, prepared by NextEleven. No systems were accessed, scanned, or harmed in its production. The three servers reviewed are reference implementations maintained by the Model Context Protocol project; this report assesses their documented permission models, not the competence or intent of their maintainers, whose documentation was candid enough to source most of these findings.*
