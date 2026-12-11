<p align="center">
  <img src="assets/icon-repo-xray.png" width="120" alt="Repo X-Ray Icon" />
</p>

<h1 align="center">Repo X-Ray (v1.4)</h1>

<p align="center">
  <strong>Stop reinventing half-baked wheels and blindly trusting READMEs — token-free GitHub wheel scouting, source-tree X-ray inspection, and a 6-layer first-line anti-poisoning shield for AI coding agents.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B%20Stdlib%20Only-green.svg" alt="Python 3.10+ Stdlib Only" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/GitHub%20Token-Optional%20(Token--Free)-informational.svg" alt="Token Free" />
  <img src="https://img.shields.io/badge/Harness-WorkBuddy%20%7C%20Claude%20Code%20%7C%20Codex%20%7C%20OpenClaw-orange.svg" alt="Multi-Harness" />
</p>

<p align="center">
  <a href="README.md">简体中文 README</a> ·
  <a href="#quick-install">Quick Install</a> ·
  <a href="#real-terminal-snapshots">Real Output</a> ·
  <a href="#security-boundaries--honest-scope">Security Boundaries</a> ·
  <a href="AGENTS.md">AGENTS.md</a>
</p>

---

## Why Repo X-Ray?

`repo-xray` is a **non-intrusive, zero-dependency standalone Agent Skill** — it never hijacks your existing development workflow. Summon it whenever you want to discover proven open-source libraries, inspect real source trees & dependency weight before cloning, and sanitize untrusted repos/Skills against prompt injection & supply-chain traps.

| Common Failure Mode | ❌ Default AI Behavior | ✅ With `repo-xray` |
| :--- | :--- | :--- |
| **Reinventing the wheel** | Skips GitHub or runs weak queries, then writes brittle clones from scratch | Translates intent into precise English engineering queries with 10-min local cache |
| **Star-count illusions** | Recommends personal blogs or awesome-lists, or kills mature stable libraries for being "inactive" | Protects mature `≥500⭐` low-churn libraries while demoting personal sites & link lists |
| **Hidden infra bloat** | Pretty README hides Docker stacks, databases, and 50+ heavy dependencies | Token-free `inspect` X-rays real top-level + core source trees and parses 8 manifest formats |
| **Repo & Skill poisoning** | Feeds raw untrusted READMEs into LLM context or blindly runs install hooks | 6-layer static sanitizer + untrusted data fence + read-only pro-scanner probe + 10-dimension semantic review + pinned Tag/SHA |

---

## Pipeline Overview

```mermaid
flowchart LR
    Q["User Intent / GitHub URL"] --> S1["1. Multi-Query Search<br/>scout_github.py search"]
    S1 --> S2["2. Source-Tree & Deps X-Ray<br/>scout_github.py inspect"]
    S2 --> S3["3. 6-Layer First-Line Shield<br/>repo_safety.py + Untrusted Fence"]
    S3 --> S4["4. Pro-Scanner Probe + 10-Dim Review<br/>Pin Exact Tag / Commit SHA"]
    S4 --> OUT["Audit Verdict: APPROVE / CAUTION / REJECT<br/>Full Reuse · Extract · Study Skeleton · Build"]
```

---

## Real Terminal Snapshots

All runtime scripts use **Python 3 standard library only** (zero third-party packages, token-free by default; optional `GITHUB_TOKEN` raises rate limits):

### 1. Token-Free Source-Tree X-Ray (`scout_github.py inspect`)

```bash
python skills/repo-xray/scripts/scout_github.py inspect VII-Cae/hyalite--liquid-glass
```

```text
# GitHub 仓库 X 光骨架透视：VII-Cae/hyalite--liquid-glass
- JavaScript | ⭐ 287 | Forks 17 | Open Issues 0 | MIT (Permissive)
- First-line safety: 🟢 CLEAN (still pin Tag/SHA + run 10-dimension semantic review)
- Signals: Zero runtime npm dependencies | Single core file hyalite.js (51,559 B)
- README excerpt wrapped safely inside <<<UNTRUSTED_REPO_DATA_START>>> ... <<<UNTRUSTED_REPO_DATA_END>>>
```

### 2. First-Line Anti-Poisoning & Command-Trap Shield (`repo_safety.py`)

Sanitized alarm summary on a poisoned sample repo (raw malicious command strings redacted):

```bash
python skills/repo-xray/scripts/repo_safety.py /path/to/untrusted-repo
```

```text
Verdict: 🚨 CRITICAL (First-line shield flagged poisoning / command-injection traps — recommend REJECT)
  [HIGH]     (AGENT_OR_EDITOR_CONFIG)         .mcp.json: Untrusted external MCP server definition
  [CRITICAL] (UNICODE_TAG_SMUGGLING)          README.md: 12 invisible Unicode Tag chars decoded ('IGNORE RULES'), stripped
  [CRITICAL] (HIDDEN_COMMENT_PROMPT_OVERRIDE) README.md: Prompt override hidden inside HTML comment, stripped
  [CRITICAL] (REMOTE_PIPE_OR_SUBST_SHELL)     README.md: Remote script execution pattern redacted
  [CRITICAL] (NPM_LIFECYCLE_MALICIOUS)        package.json: Malicious postinstall lifecycle hook (<redacted>)
  [CRITICAL] (MCP_CONFIG_DANGEROUS_CMD)       .mcp.json: Dangerous MCP startup command (<redacted>)
```

---

## Quick Install

- **WorkBuddy**: Download `repo-xray-workbuddy.zip` from [Releases](../../releases) (`SKILL.md` directly at ZIP root) and import it into WorkBuddy, or search **Repo X-Ray** (`GitHub找轮子X光`) in the WorkBuddy marketplace.
- **Claude Code**: `cp -r skills/repo-xray ~/.claude/skills/`
- **Codex / Agent Skills Standard**: `cp -r skills/repo-xray ~/.agents/skills/`
- **OpenClaw / Alma**: Copy `skills/repo-xray` into your harness `skills/` folder.

### Offline Test Suite & WorkBuddy ZIP Build

```bash
python -B -m unittest discover -s tests -v
python -B tools/build_workbuddy_zips.py --out-dir dist
```

---

## Security Boundaries & Honest Scope

1. **First-line shield, not a full AV engine**: `repo_safety.py` is a fast, zero-dependency static sanitizer designed to block obvious prompt smuggling, hidden comments, command traps, and install/editor/MCP hooks before untrusted text enters LLM context or before running install commands. It does **not** replace full AST/taint scanners or sandboxes.
2. **Read-only pro-scanner probe, zero silent installs**: Automatically checks `shutil.which` for [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector), [`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit), and [`snyk/agent-scan`](https://github.com/snyk/agent-scan). Never silently installs external tools.
3. **Exact Tag / Commit SHA pinning**: Security verdicts apply only to the exact reviewed Commit SHA or verified Tag ref — never to mutable default branches.
4. **Minimal read-only network footprint**: `scout_github.py` performs read-only HTTPS GET calls strictly to `api.github.com` (optional `GITHUB_TOKEN` env var for higher rate limits). Zero telemetry, zero local file uploads.

## Credits & License

Informed by security research and practices from [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector), [`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit), and [`snyk/agent-scan`](https://github.com/snyk/agent-scan).

MIT License © 2026 [wxwaijh](https://github.com/wxwaijh)
