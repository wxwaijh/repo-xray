<p align="center">
  <img src="assets/icon-repo-xray.png" width="120" alt="Repo X-Ray Icon" />
</p>

<h1 align="center">Repo X-Ray (v2.0.0)</h1>

<p align="center">
  <strong>A strong-order dual-skill open-source scouting, comparison, and minimal extractable closure suite for AI coding agents — token-free, 3 REST calls per repo, zero dependencies, handing off to standalone <code>repo-shield</code> before you clone or copy code.</strong>
</p>

<p align="center">
  <a href="https://github.com/wxwaijh/repo-xray/actions/workflows/ci.yml"><img src="https://github.com/wxwaijh/repo-xray/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%E2%80%933.13%20Stdlib%20Only-green.svg" alt="Python 3.10-3.13 Stdlib Only" />
  <img src="https://img.shields.io/badge/Dependencies-Zero%20(Dual%20AST%20SBOM)-brightgreen.svg" alt="Zero Dependencies (Dual AST SBOM)" />
  <img src="https://img.shields.io/badge/Skills-repo--xray%20%E2%86%92%20repo--shield-orange.svg" alt="Dual Skill Suite" />
</p>

<p align="center">
  <a href="README.md">简体中文 README</a> ·
  <a href="#see-it-in-30-seconds-compare--minimal-closure-extraction">30s Demo</a> ·
  <a href="#v20-dual-skill-strong-order-architecture">Dual-Skill Architecture</a> ·
  <a href="#stage-2-repo-shield-field-calibration--regression-corpus">Repo Shield Field Test</a> ·
  <a href="#quick-install-dual-zips--dual-ast-sboms">Quick Install</a> ·
  <a href="AGENTS.md">AGENTS.md</a>
</p>

---

## See It in 30 Seconds: Compare + Minimal Closure Extraction

Zero `pip install`, zero third-party packages, zero runtime `subprocess` calls, works without a GitHub token:

### 1. Minimal Extractable Closure (`extract`): Exact files, lines & external packages needed

```bash
python skills/repo-xray/scripts/scout_github.py extract pallets/click --entry src/click/formatting.py
```

Real v2.0.0 live output (**3 REST API calls** + 8 zero-quota `raw.githubusercontent.com` fetches, pinned to 40-char Commit SHA):

```text
# Minimal Extractable Closure Blueprint: pallets/click
- Pinned Commit: `656c391b60c9` (all tree & raw fetches pinned to exact 40-char SHA)
- License: `BSD-3-Clause` — Permissive (retain upstream copyright notice in NOTICE/README)
- Stage-1 Status: 🔵 READY_FOR_SHIELD (scouting/extraction only; hand off to `repo-shield` before cloning/copying)

## 1. Closure Summary (Entry: `src/click/formatting.py`)
- Heuristic Assessment: 🟡 Moderate extractable module group (5 files / 1,327 lines, 1 external pkg)
- External Packages Required: `typing_extensions`

## 2. Exact BFS Copy Checklist
| # | Path                        | Lines | Internal Repo Deps                                              | External Deps     |
| 1 | `src/click/formatting.py`   | 329   | `src/click/_base_utils.py`, `src/click/_compat.py`, `src/click/_textwrap.py` | —                 |
| 2 | `src/click/_base_utils.py`  | 14    | —                                                               | —                 |
| 3 | `src/click/_compat.py`      | 590   | `src/click/_winconsole.py`                                      | —                 |
| 4 | `src/click/_textwrap.py`    | 102   | `src/click/_compat.py`                                          | —                 |
| 5 | `src/click/_winconsole.py`  | 292   | `src/click/_compat.py`                                          | `typing_extensions` |

- Objective Config Clues: `.devcontainer/` present (audit via `repo-shield` before opening)
- API Stats: 3 REST calls | 8 raw.githubusercontent.com fetches (0 REST quota)
```

### 2. Multi-Repo Side-by-Side Comparison (`compare`)

```bash
python skills/repo-xray/scripts/scout_github.py compare VII-Cae/hyalite--liquid-glass expressjs/express
```

Real v2.0.0 live output excerpt:

```text
| Repo (Pinned SHA)               | Stars / Status   | License | Size / Root Deps | Minimal Entry Closure                         |
| VII-Cae/hyalite--liquid-glass   | ⭐ 287 / Regular | MIT     | 3550 KB / 0 deps | 🟢 Single file `hyalite.js` (1 file/809L, 0 ext) |
| expressjs/express               | ⭐ 69781 / Active| MIT     | 10064 KB / 28    | 🔴 Tightly coupled `index.js` (7 files/2776L, 28 ext) |

- 🧩 Lightest Extractable Candidate: `VII-Cae/hyalite--liquid-glass` — 🟢 Single file `hyalite.js` (1 file/809L, 0 ext)
- 🛡️ Stage-2 Gate: Shallow-clone at the pinned Commit SHA and run standalone `repo-shield` before installing or copying.
```

### 3. Stage-2 Security Gate (`repo-shield`): Run after shallow-cloning

```bash
python skills/repo-shield/scripts/repo_safety.py /path/to/cloned-repo
```

---

## v2.0 Dual-Skill Strong-Order Architecture

v2.0.0 separates scouting/extraction from deep security auditing into **two completely self-contained, independently installable Agent Skills** inside one monorepo:

| Dimension | 🔎 Stage 1: `skills/repo-xray/` (Repo X-Ray) | 🛡️ Stage 2: `skills/repo-shield/` (Repo Shield) |
| :--- | :--- | :--- |
| **Core Mission** | **Find · Compare · Inspect · Extract** minimal closures | **Pre-clone / Post-clone static security gate & sign-off** |
| **Key Features** | `search` (protects mature ≥500⭐ repos & demotes rather than kills niche libs), `compare` (2–4 repo matrix), `inspect` (3-REST SHA-pinned X-ray), `extract` (full-repo Python root/`src` index + 0-byte/non-empty parent `__init__.py` + `tsconfig.json` `paths` + nested `package.json` `#imports` BFS closure, honest `SyntaxError`/NUL→`UNKNOWN`), automatic FIFO cache GC | Audits `.claude`/`.mcp`/`.vscode`/`.devcontainer`/`.husky` (Husky v8 calibrated)/`package.json` (`pre/post` implicit chains)/`setup.py` AST/`pyproject.toml`/`Makefile`/`Justfile`/`.gitmodules`/`.svg` (`<!ENTITY`/external DTD + `<script>` + hidden text), UTF-16/NUL/variation selectors & multi-line injection; v2.0 hardenings (`--expect-sha` local `.git/` check, fail-closed `--exclude-dir`, symlink-to-ignored-dir block, `setup.py SyntaxError`→`HIGH`) |
| **Security Posture** | Minimal self-defense shell (`xray_guard.py`) wrapping all external free text, release tags, trees, coverage gap details & closure tables inside dynamic 12-hex Nonce fences with `shlex.quote` CLI token whitelisting; **never emits a security green light** — mandates Stage-2 `repo-shield` handoff | Fail-closed `INCOMPLETE [HIGH_RISK/LOW_RISK]`, read-only `shutil.which` probe for local pro AST scanners (`SkillSpector`/`agent-audit`/`agent-scan`), 10-dim human/LLM checklist → `APPROVE` / `CAUTION` / `REJECT` |
| **Self-Contained Release** | `repo-xray-workbuddy.zip` (7 files) + `repo-xray.cdx.json` (AST-verified 0 third-party deps) | `repo-shield-workbuddy.zip` (5 files) + `repo-shield.cdx.json` (AST-verified 0 third-party deps) |

---

## Stage-2 `repo-shield` Field Calibration & Regression Corpus

Tested directly via `git clone --depth 1` against 6 well-known repositories:
- **`expressjs/express`**, **`psf/requests`**, **`anthropics/skills`**: `🟢 NO_MATCH_IN_SCOPE` (exit `0`)
- **`pallets/flask`**, **`pallets/click`**: `🟡 REVIEW` (exit `0` — devcontainer & test string literal cleanly audited as `REVIEW`, never false `CRITICAL` and never silently dropped)
- **`axios/axios`**: `🟠 HIGH` (exit `1` — legitimately surfaces `docs/package.json` `postinstall: patch-package` supply-chain risk while calibrating `husky`/`commitlint` to `REVIEW`)

Author-built offline adversarial regression suite (`python -B tools/run_security_eval.py` — *not an independent third-party benchmark*): **40/40 PASS** (**28/28** malicious regression cases, **0/7** benign high-severity false alarms, **5/5** coverage & parser-honesty calibration cases).

---

## Quick Install (Dual ZIPs + Dual AST SBOMs)

- **WorkBuddy**: Download `repo-xray-workbuddy.zip` and/or `repo-shield-workbuddy.zip` from [Releases](../../releases) (`SKILL.md` at ZIP root) and import directly.
- **Claude Code**: `cp -r skills/repo-xray skills/repo-shield ~/.claude/skills/`
- **Codex / Agent Skills Standard**: `cp -r skills/repo-xray skills/repo-shield ~/.agents/skills/`

Every GitHub Release uses **SHA-pinned GitHub Actions** with isolated `build` and zero-checkout `publish` jobs, shipping both ZIPs, both AST-verified **CycloneDX 1.5 SBOMs**, `SHA256SUMS.txt`, and **GitHub Artifact Attestation**:

```bash
gh attestation verify repo-xray-workbuddy.zip -R wxwaijh/repo-xray \
  --signer-workflow wxwaijh/repo-xray/.github/workflows/release.yml \
  --source-ref refs/tags/v2.0.0

gh attestation verify repo-shield-workbuddy.zip -R wxwaijh/repo-xray \
  --signer-workflow wxwaijh/repo-xray/.github/workflows/release.yml \
  --source-ref refs/tags/v2.0.0
```

Local full verification gates:

```bash
python -B -m unittest discover -s tests -v
python -B tools/run_security_eval.py
python -B tools/build_workbuddy_zips.py --out-dir dist
python -B tools/validate_skill.py skills/repo-xray --zip dist/repo-xray-workbuddy.zip
python -B tools/validate_skill.py skills/repo-shield --zip dist/repo-shield-workbuddy.zip
python -B tools/generate_sbom.py --zip dist/repo-xray-workbuddy.zip --skill-dir skills/repo-xray --out dist/repo-xray.cdx.json
python -B tools/generate_sbom.py --zip dist/repo-shield-workbuddy.zip --skill-dir skills/repo-shield --out dist/repo-shield.cdx.json
python -B skills/repo-shield/scripts/repo_safety.py skills/repo-xray --strict
python -B skills/repo-shield/scripts/repo_safety.py skills/repo-shield --strict
```

---

## Honest Boundaries

1. **`repo-xray` `READY_FOR_SHIELD` is not a security approval**: Always hand off the pinned Commit SHA to `repo-shield` before cloning, installing, or copying code.
2. **Heuristic minimal closure**: Static import resolution cannot cover runtime dynamic loaders or reflection; `SyntaxError` / dynamic imports are always flagged `UNKNOWN` / `PARTIAL`.
3. **`repo-shield` `NO_MATCH_IN_SCOPE` is not proof of safety**: Static pre-screening cannot catch multi-file dynamic payload assembly, compiled binaries, or semantic exfiltration through legitimate SDKs.
4. **Minimal read-only network & private FIFO cache**: Read-only HTTPS GET strictly to `api.github.com` and `raw.githubusercontent.com`, stripping `Authorization` on cross-host redirects, disabling all disk caching whenever `GITHUB_TOKEN` is set, with per-user `0700` atomic cache pruned FIFO (200 files / 15 MB / 24h). Zero telemetry, zero local file uploads.

## Credits & License

Informed by [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector), [`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit), and [`snyk/agent-scan`](https://github.com/snyk/agent-scan).

MIT License © 2026 [wxwaijh](https://github.com/wxwaijh)
