<p align="center">
  <img src="assets/icon-repo-xray.png" width="120" alt="Repo X-Ray Icon" />
</p>

<h1 align="center">Repo X-Ray (v1.5)</h1>

<p align="center">
  <strong>Stop reinventing half-baked wheels and blindly trusting READMEs — token-free GitHub wheel scouting, Commit-SHA-pinned Monorepo X-ray inspection, and a zero-dependency first-line static safety shield for AI coding agents.</strong>
</p>

<p align="center">
  <a href="https://github.com/wxwaijh/repo-xray/actions/workflows/ci.yml"><img src="https://github.com/wxwaijh/repo-xray/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%E2%80%933.13%20Stdlib%20Only-green.svg" alt="Python 3.10-3.13 Stdlib Only" />
  <img src="https://img.shields.io/badge/Dependencies-Zero%20(AST%20SBOM)-brightgreen.svg" alt="Zero Dependencies (AST SBOM)" />
  <img src="https://img.shields.io/badge/Harness-WorkBuddy%20%7C%20Claude%20Code%20%7C%20Codex%20%7C%20OpenClaw-orange.svg" alt="Multi-Harness" />
</p>

<p align="center">
  <a href="README.md">简体中文 README</a> ·
  <a href="#quick-install">Quick Install</a> ·
  <a href="#offline-regression-corpus--supply-chain-provenance">Regression & Provenance</a> ·
  <a href="#honest-security-boundaries--known-blindspots">Security Boundaries</a> ·
  <a href="AGENTS.md">AGENTS.md</a>
</p>

---

## Why Repo X-Ray?

`repo-xray` is a **non-intrusive, zero-dependency standalone Agent Skill** — it never hijacks your existing workflow. Summon it to discover proven open-source libraries, X-ray Commit-SHA-pinned trees & Monorepo dependencies before cloning, and run a fail-closed first-line static pre-screen before handing off to pro AST engines or human review.

| Common Failure Mode | ❌ Default AI Behavior | ✅ With `repo-xray` v1.5 |
| :--- | :--- | :--- |
| **Reinventing the wheel** | Skips GitHub or runs weak queries, then writes brittle clones from scratch | Translates intent into precise English queries with per-user private atomic cache |
| **Star-count illusions** | Recommends personal blogs/awesome-lists or kills mature low-churn repos | Protects mature `≥500⭐` repos while demoting personal sites & link lists |
| **Branch drift / TOCTOU & Monorepos** | Fetches mutable `main` refs, conflates Release Tags with HEAD, and misses `workspaces` sub-packages | **Resolves exact 40-char Commit SHA first**, pins every `/contents?ref=<sha>` and `raw.githubusercontent.com/<sha>` fetch to it, independently verifies Release Tag SHA parity, and parses `workspaces` / `pnpm-workspace.yaml` |
| **Agent config traps & fail-open bypasses** | Fooled by UTF-16/NUL/variation-selector/padding bypasses, or shows green on 0 files | Scans `.claude/settings*.json` (hooks/`env`/`apiKeyHelper`/`statusLine`), `.mcp.json`, `.vscode/`, `.devcontainer/`, `.husky/`, `binding.gyp`, multi-line redaction & bounded source files; **reports `INCOMPLETE` on any coverage gap** and splits verdicts into 3 explicit dimensions |

---

## Pipeline Overview

```mermaid
flowchart LR
    Q["User Intent / GitHub URL"] --> S1["1. Multi-Query Search<br/>scout_github.py search"]
    S1 --> S2["2. Commit-SHA-Pinned X-Ray<br/>inspect + raw Offloading + Tag Parity"]
    S2 --> S3["3. First-Line Static Pre-Screen<br/>repo_safety.py (Configs / Source / Redaction)"]
    S3 --> S4["4. Three-Dimension Security Report<br/>Static Scope + Pro AST Probe + 10-Dim Checklist"]
    S4 --> OUT["Decision: Reuse · Extract · Reference · Build · Reject"]
```

---

## Real v1.5 Terminal Snapshot

```bash
python skills/repo-xray/scripts/scout_github.py inspect VII-Cae/hyalite--liquid-glass
```

```text
# GitHub 仓库 X 光骨架透视：VII-Cae/hyalite--liquid-glass
- JavaScript | ⭐ 287 | Forks 17 | Open Issues 0 | MIT (Permissive)
- Scanned Commit Pin: `b9f27192a725` (full 40-char SHA pinned across all tree & raw fetches)
- Release Tag Parity: Latest Release Tag `v0.5.0` (not separately scanned; points to `3c7eb86d7457` — DOES NOT match scanned Commit!)
- Structure Signals: Monorepo=No | Entry candidate: `hyalite.js` | Zero runtime npm deps
- ① First-line static pre-screen (3 artifacts: 2 raw fetches + repo.description): 🟢 NO_MATCH_IN_SCOPE (not proven safe)
- ② Local pro AST scanner: NOT_INSTALLED (never silently installed)
- ③ Human & LLM 10-dim semantic review: PENDING_MANUAL_REVIEW
- Fetch stats: 6 REST calls | 2 raw.githubusercontent.com fetches (0 REST quota)
```

---

## Offline Regression Corpus & Supply-Chain Provenance

Every CI run (`ubuntu-24.04` Python `3.10–3.13` + `windows-latest` Python `3.11 / 3.13`) executes the full unit suite, `tools/run_security_eval.py`, and an AST-verified **CycloneDX 1.5 SBOM** generator (`tools/generate_sbom.py`):

> **Honest note**: The table below is an **author-built offline adversarial regression corpus** designed to prevent known bypass regressions — **not an independent third-party security benchmark**.

| Author Regression Group | Cases | v1.5 Result | Coverage |
| :--- | :---: | :---: | :--- |
| **Malicious Regression Cases** | 17 | **17/17 PASS** | `main.py` download-exec, `.claude/settings.json` hooks/`env` hijack/`apiKeyHelper`, multi-line prompt injection, Unicode Tags, consecutive variation selectors & fullwidth NFKC, hidden HTML comments, UTF-16 BOM `CLAUDE.md`, JS NUL-byte+`fetch/eval`, Python Base64→`exec`, Monorepo `postinstall`, `.mcp.json` remote URL & `env`, JSONC+Unicode escape `folderOpen`, `.devcontainer`/`.husky`, negation-hedge bypass & `binding.gyp` |
| **Benign Regression Cases (High-Severity False Alarms)** | 4 | **0/4 False High** | Standard MCP README unpinned command (downgraded to `🟡 REVIEW` advisory, exit 0; exit 4 with `--strict`), `cp -r skills/... ~/.claude/skills/`, negated privacy disclaimers, normal Python source files |
| **Coverage-Gap Calibration** | 3 | **3/3 PASS** | 0-file directory, >250-file padding cap, and >200 KB oversized source file all strictly report `⚪ INCOMPLETE` (exit `3`), never green |

Every GitHub Release uses **SHA-pinned GitHub Actions** with isolated `build` (`contents: read`, `persist-credentials: false`) and `publish` (no repo code checkout) jobs, attaching `repo-xray-workbuddy.zip`, AST-verified `sbom.cdx.json`, `SHA256SUMS.txt`, and **GitHub Artifact Attestation** provenance:

```bash
gh attestation verify repo-xray-workbuddy.zip -R wxwaijh/repo-xray \
  --signer-workflow wxwaijh/repo-xray/.github/workflows/release.yml \
  --source-ref refs/tags/v1.5.0
```

---

## Quick Install

- **WorkBuddy**: Download `repo-xray-workbuddy.zip` from [Releases](../../releases) (`SKILL.md` directly at ZIP root) and import it, or search **Repo X-Ray** (`GitHub找轮子X光`) in WorkBuddy.
- **Claude Code**: `cp -r skills/repo-xray ~/.claude/skills/`
- **Codex / Agent Skills Standard**: `cp -r skills/repo-xray ~/.agents/skills/`
- **OpenClaw / Alma**: Copy `skills/repo-xray` into your harness `skills/` folder.

```bash
python -B -m unittest discover -s tests -v
python -B tools/run_security_eval.py
python -B tools/build_workbuddy_zips.py --out-dir dist
python -B tools/validate_skill.py skills/repo-xray --zip dist/repo-xray-workbuddy.zip
python -B tools/generate_sbom.py --zip dist/repo-xray-workbuddy.zip --skill-dir skills/repo-xray --out dist/sbom.cdx.json
python -B skills/repo-xray/scripts/repo_safety.py skills/repo-xray --strict
```

---

## Honest Security Boundaries & Known Blindspots

1. **`NO_MATCH_IN_SCOPE` does not mean proven safe**: `repo_safety.py` is a fast, zero-dependency first-line static pre-screen, **not** a full security audit or sandbox. Known static blindspots include:
   - Multi-file / runtime dynamic string assembly constructing commands;
   - Compiled binaries, encrypted payloads, or extreme oversized files (>2 MB);
   - Pure semantic data exfiltration via legitimate SDKs to attacker-controlled domains.
2. **10-dimension semantic checklist**: The checklist in `SKILL.md` guides LLM and human review; its rigor depends on execution quality. Always review entry scripts and Agent configs manually or test unfamiliar repos inside a sandbox.
3. **Zero silent installs, no runtime `subprocess` calls**: Read-only `shutil.which` probes for [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector), [`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit), and [`snyk/agent-scan`](https://github.com/snyk/agent-scan). Runtime scripts never invoke `subprocess` or harvest local CLI credentials.
4. **Minimal read-only network & private cache**: `scout_github.py` performs read-only HTTPS GET requests strictly to `api.github.com` and `raw.githubusercontent.com` (stripping `Authorization` on cross-host redirects, disabling content caching when `GITHUB_TOKEN` is set, using per-user `0700` atomic cache). Zero telemetry, zero local file uploads.

## Credits & License

Informed by [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector), [`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit), and [`snyk/agent-scan`](https://github.com/snyk/agent-scan).

MIT License © 2026 [wxwaijh](https://github.com/wxwaijh)
