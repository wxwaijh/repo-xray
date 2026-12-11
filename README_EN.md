<p align="center">
  <img src="assets/icon-repo-xray.png" width="120" alt="Repo X-Ray Icon" />
</p>

<h1 align="center">Repo X-Ray (v1.6.0)</h1>

<p align="center">
  <strong>Stop reinventing half-baked wheels and blindly trusting READMEs — token-free GitHub wheel scouting, 3-call REST Commit-SHA-pinned X-ray with entry-file extractability analysis, and a modular zero-dependency first-line static safety shield.</strong>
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
  <a href="#real-world-6-repo-field-test-v15--v160">6-Repo Field Test</a> ·
  <a href="#offline-regression-corpus--supply-chain-provenance">Regression & Provenance</a> ·
  <a href="#honest-security-boundaries--known-blindspots">Security Boundaries</a> ·
  <a href="AGENTS.md">AGENTS.md</a>
</p>

---

## See It in 30 Seconds: One Command, Real Architecture & Honest Scope

Zero `pip install`, zero third-party packages, zero runtime `subprocess` calls, works without a GitHub token:

```bash
python skills/repo-xray/scripts/scout_github.py inspect VII-Cae/hyalite--liquid-glass
```

Real v1.6.0 output snapshot (**3 REST API calls** + 4 zero-quota `raw.githubusercontent.com` fetches, automatic entry-file coupling analysis, honest `PARTIAL_REMOTE` whenever unscanned source files remain):

```text
# GitHub Repo X-Ray: VII-Cae/hyalite--liquid-glass
- JavaScript | ⭐ 287 | Forks 17 | Open Issues 0 | MIT (Permissive)
- Scanned Commit Pin: `b9f27192a725` (full 40-char SHA pinned across recursive tree & raw fetches)
- Release Tag Parity: Skipped in anonymous mode to save REST quota (pass `--check-release` to enable)
- Structure Signals: Monorepo=No | Entry candidate: `hyalite.js` | Zero runtime npm deps
- Entry Extractability: `hyalite.js` -> 🟢 Standalone zero-coupling (809 lines, 0 internal imports, 0 external deps)
- ① First-line static pre-screen (5 remote artifacts scanned; 4 repo source files not fetched): 🔵 PARTIAL_REMOTE (clone and run local repo_safety.py!)
- ② Local pro AST scanner: NOT_INSTALLED (never silently installed)
- ③ Human & LLM 10-dim semantic review: PENDING_MANUAL_REVIEW
- Fetch stats: 3 REST calls | 4 raw.githubusercontent.com fetches (0 REST quota)
<<<UNTRUSTED_REPO_DATA_00bfe8ded37c_START (one-time random hex Nonce fence)>>>
  ...directory skeleton, manifests & sanitized README excerpt...
<<<UNTRUSTED_REPO_DATA_00bfe8ded37c_END>>>
```

After cloning, run the local pre-screen before opening your editor or installing dependencies:

```bash
python skills/repo-xray/scripts/repo_safety.py /path/to/cloned-repo
```

---

## Why Repo X-Ray?

`repo-xray` is a **non-intrusive, zero-dependency standalone Agent Skill** — it never hijacks your existing workflow. Summon it to discover proven open-source libraries, X-ray Commit-SHA-pinned trees & entry-file extractability before cloning, and run a fail-closed first-line static pre-screen before handing off to pro AST engines or human review.

| Common Failure Mode | ❌ Default AI Behavior | ✅ With `repo-xray` v1.6.0 |
| :--- | :--- | :--- |
| **Reinventing wheels / killing finished niche libs** | Weak queries or kills low-star finished libraries for being >1 yr old | Multi-query English scouting with per-user private atomic cache (`search→inspect` metadata reuse); protects `≥500⭐` repos and demotes (never hard-rejects) stale low-star libs |
| **REST quota burn & guessing extractability** | Burns 60/hr anonymous quota on per-folder `/contents` calls; guesses if a file is standalone | **Single `git/trees/{sha}?recursive=1` call** cuts typical anonymous `inspect` to **3 REST calls**; fetches entry samples at 0 REST cost for Python AST & JS/TS coupling analysis |
| **Remote green / local red contradiction** | Shows green after reading README only; `inspect` always exits 0 | **Resolves 40-char Commit SHA first**, fetches `SKILL.md`/hook-referenced scripts + entry samples via raw CDN, outputs **`🔵 PARTIAL_REMOTE`** whenever unscanned code remains, and aligns CLI exit codes (`1` HIGH/CRITICAL, `3` INCOMPLETE) |
| **Agent/build-chain traps & noisy false alarms** | Misses `.claude`/`.mcp`/`setup.py`/`Justfile`/`.gitmodules`/`.svg`, or spams HIGH on `husky`/test fixtures/lockfiles | **7 clean pure-stdlib modules** with one-time random **12-hex Nonce fencing**, `REVIEW` vs `HIGH`/`CRITICAL` hook calibration, non-exec noise filtering, and `HIGH_RISK` / `LOW_RISK` `INCOMPLETE` tiering |

---

## Real-World 6-Repo Field Test (v1.5 → v1.6.0)

Tested directly via `git clone --depth 1` against 6 well-known production repositories without weakening real security detections:

| Real Repository | v1.5.0 Result | **v1.6.0 Field Result** | What Changed |
| :--- | :---: | :---: | :--- |
| **`expressjs/express`** | `🟢 NO_MATCH_IN_SCOPE` | **`🟢 NO_MATCH_IN_SCOPE`** (151 files, exit 0) | Clean zero false positives |
| **`psf/requests`** | `⚪ INCOMPLETE` (883 KB logo SVG skipped) | **`🟢 NO_MATCH_IN_SCOPE`** (61 files, exit 0) | Scans SVGs up to 2 MB for XML/script/hidden-prompt traps without false `INCOMPLETE` |
| **`anthropics/skills`** | `⚪ INCOMPLETE` (436 ghost refs) | **`🟢 NO_MATCH_IN_SCOPE`** (114 files, exit 0) | Fixed extension-guessing bug: only real on-disk files count toward ref-trace budget |
| **`pallets/flask`** | `🟠 HIGH` (false alarm) | **`🟡 REVIEW`** (105 files, exit 0) | Standard `.devcontainer` hook calibrated to `REVIEW` while still deep-scanning its `.sh` script |
| **`pallets/click`** | `🚨 CRITICAL` (test string fixture) | **`🟡 REVIEW`** (115 files, exit 0) | Python `tokenize` distinguishes inert test string literals from real `os.system`/`subprocess` sinks |
| **`axios/axios`** | `🟠 HIGH` (multiple FPs + skipped `lib/env`) | **`🟠 HIGH`** (250 files, exit 1) | Restored `lib/env/` scanning; calibrated `husky`/`commitlint`/devcontainer to `REVIEW`; **honestly retains `HIGH` on `docs/package.json` `postinstall: patch-package`** |

---

## Offline Regression Corpus & Supply-Chain Provenance

Every CI run (`ubuntu-24.04` Python `3.10–3.13` + `windows-2022` Python `3.11 / 3.13`) executes the full unit suite (including a cross-file version consistency gate), `tools/run_security_eval.py`, and an AST-verified **CycloneDX 1.5 SBOM** generator (`tools/generate_sbom.py`):

> **Honest note**: The table below is an **author-built offline adversarial regression corpus** designed to prevent known bypass regressions — **not an independent third-party security benchmark**.

| Author Regression Group | Cases | v1.6.0 Result | Coverage |
| :--- | :---: | :---: | :--- |
| **Malicious Regression Cases** | 22 | **22/22 PASS** | `main.py` download-exec, `.claude/settings.json` hooks/`env` hijack/`apiKeyHelper`, multi-line prompt injection, Unicode Tags, consecutive variation selectors & fullwidth NFKC, hidden HTML comments, UTF-16 BOM `CLAUDE.md`, JS NUL-byte+`fetch/eval`, Python Base64→`exec`, Monorepo `postinstall`, `.mcp.json` remote URL & `env`, JSONC+Unicode escape `folderOpen`, `.devcontainer`/`.husky`, negation-hedge bypass & `binding.gyp`, **`setup.py` AST `cmdclass`, `.gitmodules ext::`, `.svg` hidden prompt + `<script>`, `Justfile` backtick, malicious `tests/test_evil.py` `os.system`** |
| **Benign Regression Cases (High-Severity False Alarms)** | 7 | **0/7 False High** | Standard MCP README unpinned command (`🟡 REVIEW`), `cp -r skills/... ~/.claude/skills/`, negated privacy disclaimers, normal Python apps, **benign `prepare: husky` / `commitlint` / `.pre-commit` / `devcontainer` (`🟡 REVIEW`), `click`-style test string literal, `anthropics/skills`-style example refs + lock/d.ts noise** |
| **Coverage-Gap Calibration** | 3 | **3/3 PASS** | 0-file directory (`HIGH_RISK`), >250-file padding cap (`LOW_RISK`), and >200 KB oversized source file (`LOW_RISK`) all strictly report `⚪ INCOMPLETE` (exit `3`), never green |

Every GitHub Release uses **SHA-pinned GitHub Actions** with isolated `build` (`contents: read`, `persist-credentials: false`) and `publish` (no repo code checkout) jobs, attaching `repo-xray-workbuddy.zip` (7 pure-stdlib modules), AST-verified `sbom.cdx.json`, `SHA256SUMS.txt`, and **GitHub Artifact Attestation** provenance:

```bash
gh attestation verify repo-xray-workbuddy.zip -R wxwaijh/repo-xray \
  --signer-workflow wxwaijh/repo-xray/.github/workflows/release.yml \
  --source-ref refs/tags/v1.6.0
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

1. **`NO_MATCH_IN_SCOPE` / `PARTIAL_REMOTE` does not mean proven safe**: `repo_safety.py` is a fast, zero-dependency first-line static pre-screen, **not** a full security audit or sandbox. Known static blindspots include:
   - Multi-file / runtime dynamic string assembly constructing commands;
   - Compiled binaries, encrypted payloads, or extreme oversized files (>2 MB);
   - Pure semantic data exfiltration via legitimate SDKs to attacker-controlled domains.
2. **10-dimension semantic checklist**: The checklist in `SKILL.md` guides LLM and human review; its rigor depends on execution quality. Always review entry scripts and Agent configs manually or test unfamiliar repos inside a sandbox.
3. **Zero silent installs, no runtime `subprocess` calls**: Read-only `shutil.which` probes for [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector), [`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit), and [`snyk/agent-scan`](https://github.com/snyk/agent-scan). Runtime scripts never invoke `subprocess` or harvest local CLI credentials.
4. **Minimal read-only network & private cache**: `scout_github.py` performs read-only HTTPS GET requests strictly to `api.github.com` and `raw.githubusercontent.com` (stripping `Authorization` on cross-host redirects, disabling content caching when `GITHUB_TOKEN` is set, using per-user `0700` atomic cache). Zero telemetry, zero local file uploads.

## Credits & License

Informed by [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector), [`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit), and [`snyk/agent-scan`](https://github.com/snyk/agent-scan).

MIT License © 2026 [wxwaijh](https://github.com/wxwaijh)
