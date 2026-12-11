#!/usr/bin/env python3
"""
scout_render.py — repo-xray v1.6.0 离线语义信号分析、清单解析与安全报告渲染器（纯标准库）。

职责：
  - 协议分类、维护态分类、非轮子信号识别与字段级脱毒白名单；
  - package.json / pyproject.toml / setup.py / Makefile / Justfile / go.mod / Cargo.toml 等清单解析；
  - `analyze_inspection_payload`：纯离线确定性 X 光透视结构化分析；
  - `render_search_markdown` / `render_inspect_markdown`：采用随机 12 位 Hex Nonce 围栏的安全报告渲染。
"""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

import code_coupling
import repo_safety
from github_client import COMMIT_SHA_RE
from safety_rules import (
    IGNORED_DIRS,
    SOURCE_SCRIPT_EXTS,
    VERSION,
    clean_rel_prefix,
    is_noise_non_exec_file,
)

MAX_REMOTE_ENTRY_SAMPLES = 2
SAFE_NAME_RE = re.compile(r"^[\w.\-/@+: ]{1,100}$")

PERMISSIVE_LICENSES = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "0BSD",
    "Zlib",
    "WTFPL",
}
WEAK_COPYLEFT_LICENSES = {"MPL-2.0", "LGPL-2.1", "LGPL-3.0", "EPL-2.0"}
STRONG_COPYLEFT_LICENSES = {"GPL-2.0", "GPL-3.0", "AGPL-3.0"}

NON_WHEEL_NAME_PATTERNS = (
    (re.compile(r"(^|[-_/])awesome([-_]|$)", re.I), "疑似导航合集(awesome-list)"),
    (re.compile(r"\.github\.io$", re.I), "疑似个人主页/博客(.github.io)"),
    (re.compile(r"\.(me|dev|blog|site|io)$", re.I), "疑似个人站点/作品集域名仓"),
)
NON_WHEEL_DESC_PATTERNS = (
    (re.compile(r"\b(personal website|my personal|portfolio|personal blog|my blog)\b", re.I), "简介显示为个人网站/博客"),
    (re.compile(r"\b(curated list|awesome list|collection of links|resources list)\b", re.I), "简介显示为链接合集而非代码轮子"),
    (re.compile(r"\b(interview questions|study notes|cheatsheet|roadmap)\b", re.I), "简介显示为学习笔记/题库"),
    (re.compile(r"(个人网站|个人博客|导航站|学习笔记|面试题|资源合集)"), "简介显示为个人站或资料合集"),
)

HEAVY_INFRA_FILES = {
    "Dockerfile": "含 Dockerfile（可能涉及容器部署）",
    "docker-compose.yml": "含 docker-compose.yml（多服务/后端编排）",
    "docker-compose.yaml": "含 docker-compose.yaml（多服务/后端编排）",
    "compose.yml": "含 compose.yml（多服务编排）",
    ".env.example": "含 .env.example（需配置环境变量）",
}
DEFAULT_MONOREPO_PARENT_DIRS = ("packages", "apps", "skills")
MONOREPO_MARKER_FILES = frozenset({"pnpm-workspace.yaml", "turbo.json", "lerna.json", "nx.json", "rush.json"})
TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec", "specs"})
ENTRY_FILE_RE = re.compile(
    r"^(?:index|main|cli|app|server|mod|lib|__init__)\.(?:py|js|mjs|cjs|ts|tsx|go|rs)$|^SKILL\.md$",
    re.I,
)


def parse_iso_utc(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def classify_license(license_obj: Any) -> tuple[str, str]:
    spdx = "NONE"
    if isinstance(license_obj, dict):
        spdx = str(license_obj.get("spdx_id") or "NONE").strip() or "NONE"
    elif isinstance(license_obj, str) and license_obj.strip():
        spdx = license_obj.strip()

    if spdx in PERMISSIVE_LICENSES:
        return spdx, "🟢 商用友好（宽松协议）"
    if spdx in WEAK_COPYLEFT_LICENSES:
        return spdx, "🟡 弱传染（改源码须开源，调用相对安全）"
    if spdx in STRONG_COPYLEFT_LICENSES:
        return spdx, "🔴 强传染（闭源商用高风险，建议仅扒骨架参考）"
    if spdx == "NOASSERTION":
        return spdx, "🟡 自定义/双协议（须人工核读 LICENSE 原文）"
    return "NONE", "🔴 未声明协议（默认全版权保留，严禁直接复制商用）"


def classify_maintenance(days_since_push: int, stars: int, archived: bool, disabled: bool) -> tuple[str, bool]:
    """返回 (中文维护态标签, 是否硬淘汰)。仅 disabled 硬淘汰；低星长期未动仓降权保留不误杀完结小库！"""
    if disabled:
        return "⛔ 已禁用(disabled)", True
    if archived:
        return "📦 已归档(只读历史仓，仅宜扒架构思路)", False
    if days_since_push <= 90:
        return f"🟢 活跃维护（{days_since_push} 天前更新）", False
    if days_since_push <= 365:
        return f"🟢 常规维护（{days_since_push} 天前更新）", False
    if stars >= 500:
        return f"🔵 成熟低变动（{days_since_push} 天前更新，高星稳定库不误杀）", False
    return f"🟡 长期未变动低星仓（{days_since_push} 天未更新，降权保留，小众完结库可复核）", False


def detect_non_wheel_signals(repo: dict[str, Any]) -> list[str]:
    signals: list[str] = []
    name = str(repo.get("name") or "")
    desc = str(repo.get("description") or "")
    topics = {str(t).lower() for t in (repo.get("topics") or [])}

    for pat, label in NON_WHEEL_NAME_PATTERNS:
        if pat.search(name):
            signals.append(label)
    for pat, label in NON_WHEEL_DESC_PATTERNS:
        if pat.search(desc):
            signals.append(label)
    if topics & {"awesome", "awesome-list", "portfolio", "personal-website", "blog"}:
        signals.append("Topic 指向合集/个人站")

    seen: set[str] = set()
    return [s for s in signals if not (s in seen or seen.add(s))]


def _sanitize_inline_text(val: str, field_name: str, findings: list[dict[str, Any]], *, max_len: int = 240) -> str:
    if not val:
        return ""
    cleaned = repo_safety.sanitize_and_scan_text(str(val), field_name, findings)
    cleaned = repo_safety.escape_untrusted_fence_markers(cleaned)
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned).replace("`", "'").strip()
    return cleaned[:max_len]


def _sanitize_safe_name(val: str, field_name: str, findings: list[dict[str, Any]]) -> str:
    raw = str(val or "")
    if not raw:
        return ""
    local_findings: list[dict[str, Any]] = []
    cleaned = repo_safety.sanitize_and_scan_text(raw, field_name, local_findings)
    findings.extend(local_findings)
    has_bad_finding = any(f["severity"] in {"HIGH", "CRITICAL"} for f in local_findings)
    if has_bad_finding or "```" in raw or "\n" in raw or "\r" in raw or not SAFE_NAME_RE.fullmatch(cleaned):
        findings.append(
            {
                "severity": "HIGH",
                "code": "SUSPICIOUS_FIELD_INJECTION",
                "source": field_name,
                "message": f"仓库元数据/路径字段 `{field_name}` 包含异常控制符、换行、代码围栏或可疑注入字符，已强制屏蔽原名！",
            }
        )
        return "<可疑名称已屏蔽>"
    return cleaned


def _sanitize_homepage(val: str, findings: list[dict[str, Any]]) -> str:
    raw = str(val or "").strip()
    if not raw:
        return ""
    cleaned = _sanitize_inline_text(raw, "repo.homepage", findings, max_len=200)
    if not re.match(r"^https?://[^\s<>\"'`]+$", cleaned, re.I):
        findings.append(
            {
                "severity": "REVIEW",
                "code": "SUSPICIOUS_HOMEPAGE_URL",
                "source": "repo.homepage",
                "message": "仓库 homepage 字段不符合标准 HTTP(S) URL 格式或含可疑文本，已屏蔽显示。",
            }
        )
        return "<非标准主页链接已屏蔽>"
    return cleaned


def evaluate_search_repo(repo: dict[str, Any], now_utc: dt.datetime, matched_queries: list[str]) -> dict[str, Any]:
    archived = bool(repo.get("archived", False))
    disabled = bool(repo.get("disabled", False))
    pushed_at = parse_iso_utc(repo.get("pushed_at") or repo.get("updated_at"))
    days_since_push = (now_utc - pushed_at).days if pushed_at else 9999

    stars = int(repo.get("stargazers_count") or 0)
    forks = int(repo.get("forks_count") or 0)
    open_issues = int(repo.get("open_issues_count") or 0)
    size_kb = int(repo.get("size") or 0)

    spdx, license_note = classify_license(repo.get("license"))
    maint_tag, hard_reject = classify_maintenance(days_since_push, stars, archived, disabled)
    non_wheel_signals = detect_non_wheel_signals(repo)

    desc_findings: list[dict[str, Any]] = []
    safe_full_name = _sanitize_safe_name(str(repo.get("full_name") or ""), "search.full_name", desc_findings)
    raw_url = str(repo.get("html_url") or "").strip()
    if raw_url and re.match(r"^https://github\.com/[^\s<>\"'`]+$", raw_url, re.I):
        safe_html_url = raw_url
    elif raw_url:
        safe_html_url = _sanitize_homepage(raw_url, desc_findings)
    else:
        safe_html_url = ""
    safe_desc = _sanitize_inline_text(str(repo.get("description") or "").strip(), "search.description", desc_findings, max_len=300)
    safe_lang = _sanitize_safe_name(str(repo.get("language") or "未知"), "search.language", desc_findings) or "未知"
    safe_topics = [_sanitize_safe_name(str(t), "search.topic", desc_findings) for t in list(repo.get("topics") or [])[:8]]
    if desc_findings:
        non_wheel_signals.append("🚨 简介或元数据命中疑似提示词注入/异常字符，已脱毒！")

    is_stale_low_star = (not archived) and (not disabled) and days_since_push > 365 and stars < 500
    if hard_reject or is_stale_low_star:
        tier = 2
    elif non_wheel_signals or archived or spdx in STRONG_COPYLEFT_LICENSES or spdx == "NONE":
        tier = 1
    else:
        tier = 0

    return {
        "full_name": safe_full_name,
        "html_url": safe_html_url,
        "description": safe_desc or "（仓库未填写简介）",
        "language": safe_lang,
        "stars": stars,
        "forks": forks,
        "open_issues": open_issues,
        "size_kb": size_kb,
        "days_since_push": days_since_push,
        "maintenance_tag": maint_tag,
        "license": spdx,
        "license_note": license_note,
        "archived": archived,
        "non_wheel_signals": non_wheel_signals,
        "topics": safe_topics,
        "matched_queries": matched_queries,
        "tier": tier,
        "hard_reject": hard_reject,
    }


def _classify_workspace_patterns(patterns: list[str]) -> tuple[list[str], list[str], list[str]]:
    parents: list[str] = []
    direct_pkgs: list[str] = []
    unsupported: list[str] = []
    for raw in patterns:
        pat = raw.strip().strip("\"'")
        if not pat or pat.startswith("!"):
            continue
        clean = clean_rel_prefix(pat).rstrip("/")
        if not clean:
            continue
        parts = clean.split("/")
        if any(p == ".." for p in parts):
            unsupported.append(f"workspace({pat})")
            continue
        if len(parts) == 1:
            if "*" in parts[0]:
                unsupported.append(f"workspace({pat})")
            elif parts[0] not in direct_pkgs:
                direct_pkgs.append(parts[0])
        elif len(parts) == 2 and parts[1] == "*" and "*" not in parts[0]:
            if parts[0] not in parents:
                parents.append(parts[0])
        else:
            unsupported.append(f"workspace({pat})")
    return parents, direct_pkgs, unsupported


def _extract_workspace_entries_from_pkg(pkg_text: str) -> tuple[list[str], list[str], list[str]]:
    try:
        pkg = json.loads(pkg_text.lstrip("\ufeff"))
    except Exception:
        return [], [], []
    if not isinstance(pkg, dict):
        return [], [], []
    ws = pkg.get("workspaces")
    patterns: list[str] = []
    if isinstance(ws, list):
        patterns = [str(x) for x in ws if isinstance(x, str)]
    elif isinstance(ws, dict) and isinstance(ws.get("packages"), list):
        patterns = [str(x) for x in ws["packages"] if isinstance(x, str)]
    return _classify_workspace_patterns(patterns)


def _extract_workspace_entries_from_pnpm(yaml_text: str) -> tuple[list[str], list[str], list[str]]:
    patterns: list[str] = []
    in_packages = False
    for line in yaml_text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            in_packages = bool(re.match(r"^packages\s*:", line))
            continue
        if in_packages:
            m = re.match(r"^\s*-\s*[\"']?([^\"'#\r\n]+?)[\"']?\s*$", line)
            if m:
                patterns.append(m.group(1).strip())
    return _classify_workspace_patterns(patterns)


def parse_manifest_summary(filename: str, text: str) -> dict[str, Any]:
    summary: dict[str, Any] = {"file": filename, "runtime": "未知", "deps": [], "dev_deps_count": 0, "signals": []}
    base_low = Path(filename).name.lower()
    fn_posix = filename.replace("\\", "/").lower()

    if base_low == "package.json":
        summary["runtime"] = "Node / Web (JavaScript/TypeScript)"
        try:
            pkg = json.loads(text.lstrip("\ufeff"))
            if not isinstance(pkg, dict):
                raise ValueError("not a dict")
            deps = [str(k) for k in (pkg.get("dependencies") or {}).keys()]
            dev_deps = [str(k) for k in (pkg.get("devDependencies") or {}).keys()]
            summary["deps"] = deps
            summary["dev_deps_count"] = len(dev_deps)
            all_names = {d.lower() for d in deps + dev_deps}
            if not deps:
                summary["signals"].append("🟢 零运行时 npm 依赖（极易直接拆件/嵌入）")
            elif len(deps) <= 5:
                summary["signals"].append(f"🟢 轻量依赖（仅 {len(deps)} 个运行时依赖）")
            elif len(deps) >= 20:
                summary["signals"].append(f"🟡 重依赖生态（{len(deps)} 个运行时依赖，整包引入成本较高）")
            if all_names & {"prisma", "mongoose", "pg", "mysql2", "sequelize", "typeorm", "redis", "ioredis"}:
                summary["signals"].append("🟡 含服务端数据库/缓存依赖（非纯前端）")
            if all_names & {"openai", "@anthropic-ai/sdk", "@google/genai", "langchain"}:
                summary["signals"].append("🟡 依赖外部大模型 API Key")
            if all_names & {"next", "nuxt", "express", "fastify", "nestjs"}:
                summary["signals"].append("ℹ️ 全栈/框架型应用结构")
        except Exception:
            summary["signals"].append("package.json 解析失败，需人工查看")
    elif base_low == "pyproject.toml":
        summary["runtime"] = "Python"
        proj_sec = re.search(r"(?ms)^\[project\]\s*$(.*?)(?=^\[|\Z)", text)
        sec_body = proj_sec.group(1) if proj_sec else text
        dep_block = re.search(r"(?m)^\s*dependencies\s*=\s*\[([\s\S]*?)\]", sec_body)
        deps: list[str] = []
        if dep_block:
            for m in re.finditer(r'["\']\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?(?:[<>=!~;\s][^"\']*)?["\']', dep_block.group(1)):
                deps.append(m.group(1))
        summary["deps"] = deps[:30]
        if not deps:
            summary["signals"].append("🟢 未声明第三方 Python 依赖（极轻量）")
        elif len(deps) <= 6:
            summary["signals"].append(f"🟢 轻量 Python 依赖（{len(deps)} 项）")
        else:
            summary["signals"].append(f"🟡 中重度 Python 依赖（{len(deps)} 项）")
    elif base_low == "setup.py":
        summary["runtime"] = "Python (setup.py)"
        req_block = re.search(r"install_requires\s*=\s*\[([\s\S]*?)\]", text)
        deps = re.findall(r'["\']\s*([A-Za-z0-9_.-]+)', req_block.group(1)) if req_block else []
        summary["deps"] = deps[:30]
        summary["signals"].append(f"ℹ️ Python setup.py 构建脚本（解析到 {len(deps)} 项 install_requires，已纳入 AST 钩子体检）")
    elif base_low == "setup.cfg":
        summary["runtime"] = "Python (setup.cfg)"
        summary["signals"].append("ℹ️ Python setup.cfg 构建配置")
    elif base_low in {"makefile", "gnumakefile", "justfile"}:
        summary["runtime"] = "Make / Just Build"
        targets = re.findall(r"^([A-Za-z0-9_.-]+)\s*:", text, re.M)
        summary["deps"] = targets[:15]
        summary["signals"].append(f"ℹ️ 含 {Path(filename).name} 构建脚本（顶层目标 {len(targets)} 个，已纳入外连暗桩体检）")
    elif base_low == "requirements.txt":
        summary["runtime"] = "Python"
        deps = []
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean and not clean.startswith("-"):
                pkg = re.split(r"[<>=!~;\[]", clean, maxsplit=1)[0].strip()
                if pkg:
                    deps.append(pkg)
        summary["deps"] = deps[:30]
        summary["signals"].append(f"🟢 轻量 Python 依赖（{len(deps)} 项）" if len(deps) <= 5 else f"🟡 Python 依赖 {len(deps)} 项")
    elif base_low == "go.mod":
        summary["runtime"] = "Go"
        deps = re.findall(r"^\s+([a-z0-9.-]+/[A-Za-z0-9_./-]+)\s+v", text, re.M)
        summary["deps"] = deps[:25]
        summary["signals"].append(f"ℹ️ Go 模块，直接/间接依赖条目 {len(deps)} 项")
    elif base_low == "cargo.toml":
        summary["runtime"] = "Rust"
        dep_block = re.search(r"\[dependencies\]([\s\S]*?)(\n\[|\Z)", text)
        deps = re.findall(r"^([A-Za-z0-9_-]+)\s*=", dep_block.group(1), re.M) if dep_block else []
        summary["deps"] = deps[:25]
        summary["signals"].append(f"ℹ️ Rust Crate，核心依赖 {len(deps)} 项")
    elif base_low == "skill.md":
        summary["runtime"] = "Agent Skill (SKILL.md)"
        summary["signals"].append("🟢 原生 Agent Skill 仓库，可直接研究其工作流与脚本结构")
    elif fn_posix.endswith((".claude/settings.json", ".claude/settings.local.json")):
        summary["runtime"] = "Claude Code Config"
        summary["signals"].append("🟡 含 Claude Code 项目级配置（已纳入钩子/环境变量安全体检）")
    elif base_low in {".mcp.json", "mcp.json"}:
        summary["runtime"] = "MCP Server Config"
        summary["signals"].append("🟠 含外部 MCP 服务启动配置（已纳入安全体检）")
    elif fn_posix.endswith(".vscode/tasks.json") or base_low.endswith(".code-workspace"):
        summary["runtime"] = "VS Code Workspace/Tasks"
        summary["signals"].append("🟡 含 VS Code 任务/工作区配置（已纳入 folderOpen 体检）")
    elif base_low == "devcontainer.json":
        summary["runtime"] = "DevContainer Config"
        summary["signals"].append("🟡 含 DevContainer 容器启动配置（已纳入自动执行命令体检）")
    elif base_low in {"claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules"}:
        summary["runtime"] = "Agent Rule / Prompt File"
        summary["signals"].append(f"🟡 含仓内 Agent 自动规则文档 `{filename}`（已纳入提示词注入快筛）")
    elif base_low == "pnpm-workspace.yaml":
        summary["runtime"] = "pnpm Workspace Config"
        summary["signals"].append("ℹ️ pnpm Monorepo 工作区定义文件")
    elif Path(filename).suffix.lower() in SOURCE_SCRIPT_EXTS:
        summary["runtime"] = f"Source Sample ({Path(filename).suffix.lower()})"
    return summary


def detect_readme_signals(readme_text: str) -> tuple[list[str], str]:
    signals: list[str] = []
    if re.search(r"\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|API_KEY)\b", readme_text):
        signals.append("🟡 README 提及需配置外部 API Key")
    if re.search(r"\bdocker\s+compose\b|\bdocker\s+run\b", readme_text, re.I):
        signals.append("🟡 README 提及 Docker 运行方式")
    if re.search(r"\bno dependencies\b|\bzero[- ]dependenc|\bsingle[- ]file\b|零依赖|单文件", readme_text, re.I):
        signals.append("🟢 README 强调零依赖 / 单文件轻量设计")

    cleaned_lines: list[str] = []
    for line in readme_text.splitlines():
        s = line.strip()
        if s.startswith("[![") or "img.shields.io" in s.lower() or (s.startswith("<img ") and "shield" in s.lower()):
            continue
        cleaned_lines.append(line)
    excerpt = "\n".join(cleaned_lines).strip()
    excerpt = re.sub(r"\n{3,}", "\n\n", excerpt)
    excerpt = repo_safety.escape_untrusted_fence_markers(excerpt)
    if len(excerpt) > 1200:
        excerpt = excerpt[:1200].rstrip() + "\n...[已截断，完整说明请查看仓库 README]"
    return signals, excerpt


def _estimate_unscanned_code_from_trees(
    root_entries: list[dict[str, Any]],
    sub_trees: dict[str, list[dict[str, Any]]],
    manifest_texts: dict[str, str],
) -> int:
    fetched_low = {k.replace("\\", "/").lower() for k in manifest_texts}
    unscanned = 0
    for e in root_entries:
        if e.get("type") != "file":
            continue
        nm = str(e.get("name") or "")
        if Path(nm).suffix.lower() in SOURCE_SCRIPT_EXTS and not is_noise_non_exec_file(nm) and nm.lower() not in fetched_low:
            unscanned += 1
    for dname, children in sub_trees.items():
        if dname in IGNORED_DIRS:
            continue
        for c in children:
            if c.get("type") != "file":
                continue
            rel = f"{dname}/{c.get('name', '')}"
            if Path(rel).suffix.lower() in SOURCE_SCRIPT_EXTS and not is_noise_non_exec_file(rel) and rel.lower() not in fetched_low:
                unscanned += 1
    return unscanned


def analyze_inspection_payload(
    repo_meta: dict[str, Any],
    root_entries: list[dict[str, Any]],
    sub_trees: dict[str, list[dict[str, Any]]],
    manifest_texts: dict[str, str],
    readme_text: str,
    now_utc: dt.datetime,
    *,
    latest_release: dict[str, Any] | None = None,
    head_commit: dict[str, Any] | None = None,
    fetch_stats: dict[str, int] | None = None,
    unfetched_artifacts: list[str] | None = None,
    truncated_artifacts: list[str] | None = None,
    skipped_artifacts: list[str] | None = None,
    monorepo_parents: list[str] | None = None,
    pin_locked: bool | None = None,
    remote_unscanned_code_count: int | None = None,
    entry_coupling: list[dict[str, Any]] | None = None,
    release_check_skipped_reason: str = "",
) -> dict[str, Any]:
    """纯离线确定性 X 光透视分析器 (v1.6.0)。"""
    extra_findings: list[dict[str, Any]] = []
    pushed_at = parse_iso_utc(repo_meta.get("pushed_at") or repo_meta.get("updated_at"))
    days_since_push = (now_utc - pushed_at).days if pushed_at else 9999
    stars = int(repo_meta.get("stargazers_count") or 0)
    archived = bool(repo_meta.get("archived", False))
    disabled = bool(repo_meta.get("disabled", False))

    spdx, license_note = classify_license(repo_meta.get("license"))
    maint_tag, _ = classify_maintenance(days_since_push, stars, archived, disabled)
    non_wheel_signals = detect_non_wheel_signals(repo_meta)

    submodules_found: list[str] = []
    for e in root_entries:
        if e.get("type") == "submodule":
            submodules_found.append(_sanitize_safe_name(str(e.get("name") or "submodule"), "submodule.name", extra_findings))
    for dname, children in sub_trees.items():
        safe_dn = _sanitize_safe_name(dname, "submodule.dir", extra_findings)
        for c in children:
            if c.get("type") == "submodule":
                safe_cn = _sanitize_safe_name(str(c.get("name") or "submodule"), "submodule.name", extra_findings)
                submodules_found.append(f"{safe_dn}/{safe_cn}")
    if submodules_found:
        extra_findings.append(
            {
                "severity": "HIGH",
                "code": "GIT_SUBMODULE_UNSCANNED",
                "source": ", ".join(submodules_found[:5]),
                "message": f"仓库包含 {len(submodules_found)} 个 Git Submodule 外部子模块，远程扫描无法透视外部仓库源码，克隆后必须单独审查！",
            }
        )

    eff_unfetched = list(unfetched_artifacts or [])
    if len(root_entries) >= 1000 and "root_entries(>=1000 truncated)" not in eff_unfetched:
        eff_unfetched.append("root_entries(>=1000 truncated)")
    for dname, children in sub_trees.items():
        if len(children) >= 1000:
            tag = f"{dname}/(>=1000 truncated)"
            if tag not in eff_unfetched:
                eff_unfetched.append(tag)

    root_names_raw = [str(e.get("name") or "") for e in root_entries]
    by_lower: dict[str, list[str]] = {}
    for rn in root_names_raw:
        if rn:
            by_lower.setdefault(rn.lower(), []).append(rn)
    for origs in by_lower.values():
        if len(origs) >= 2:
            safe_pair = ", ".join(_sanitize_safe_name(x, "root.case_collision", extra_findings) for x in origs[:4])
            extra_findings.append(
                {
                    "severity": "REVIEW",
                    "code": "FILENAME_CASE_COLLISION",
                    "source": safe_pair,
                    "message": f"仓库根目录存在仅大小写不同的重名文件（{safe_pair}），在 Windows/macOS 检出会相互覆盖或隐藏恶意副本，须人工核查！",
                }
            )

    root_names_lower = {n.lower() for n in root_names_raw}
    root_dir_names = {str(e.get("name") or "") for e in root_entries if e.get("type") == "dir"}

    root_tree = [
        {
            "name": _sanitize_safe_name(str(e.get("name") or ""), "root_tree.name", extra_findings),
            "type": str(e.get("type") or "file"),
            "size": int(e.get("size") or 0),
        }
        for e in sorted(root_entries, key=lambda x: (0 if x.get("type") == "dir" else 1, str(x.get("name") or "").lower()))
    ]

    safe_sub_trees: dict[str, list[dict[str, Any]]] = {}
    for dname, children in sub_trees.items():
        safe_d = _sanitize_safe_name(dname, "sub_tree.dir", extra_findings)
        safe_sub_trees[safe_d] = [
            {
                "name": _sanitize_safe_name(str(x.get("name") or ""), f"sub_tree.{safe_d}", extra_findings),
                "type": str(x.get("type") or "file"),
                "size": int(x.get("size") or 0),
            }
            for x in sorted(children, key=lambda x: (0 if x.get("type") == "dir" else 1, str(x.get("name") or "").lower()))[:25]
        ]

    ws_parents: set[str] = set(DEFAULT_MONOREPO_PARENT_DIRS)
    ws_direct: set[str] = set()
    ws_unsupported: list[str] = []
    if monorepo_parents:
        ws_parents.update(monorepo_parents)
    if "package.json" in manifest_texts:
        p1, d1, u1 = _extract_workspace_entries_from_pkg(manifest_texts["package.json"])
        ws_parents.update(p1)
        ws_direct.update(d1)
        ws_unsupported.extend(u1)
    if "pnpm-workspace.yaml" in manifest_texts:
        p2, d2, u2 = _extract_workspace_entries_from_pnpm(manifest_texts["pnpm-workspace.yaml"])
        ws_parents.update(p2)
        ws_direct.update(d2)
        ws_unsupported.extend(u2)

    nested_subpkg_keys = [
        k
        for k in manifest_texts
        if "/" in k
        and (
            (k.split("/", 1)[0] in ws_parents and len(k.split("/")) >= 3)
            or (k.split("/", 1)[0] in ws_direct and len(k.split("/")) == 2)
        )
    ]
    has_pkg_workspaces = bool("package.json" in manifest_texts and any(_extract_workspace_entries_from_pkg(manifest_texts["package.json"])))
    has_monorepo_marker = bool(root_names_lower & MONOREPO_MARKER_FILES) or has_pkg_workspaces
    has_multi_subdir_parent = any(
        d in ws_parents and sum(1 for c in sub_trees.get(d, []) if c.get("type") == "dir") >= 2
        for d in sub_trees
    )
    is_monorepo = has_monorepo_marker or len(nested_subpkg_keys) > 0 or has_multi_subdir_parent
    has_tests = bool(root_names_lower & TEST_DIR_NAMES)
    has_ci = ".github" in root_dir_names

    entry_candidates: list[str] = []
    root_code_files: list[str] = []
    for entry in root_tree:
        if entry["type"] != "file" or entry["name"] == "<可疑名称已屏蔽>":
            continue
        nm = entry["name"]
        if ENTRY_FILE_RE.match(nm):
            entry_candidates.append(nm)
        elif Path(nm).suffix.lower() in {".js", ".mjs", ".ts", ".py", ".go", ".rs"} and not nm.endswith(".d.ts"):
            root_code_files.append(nm)
    if not entry_candidates and 1 <= len(root_code_files) <= 2:
        entry_candidates.extend(root_code_files)
    for safe_d, children in safe_sub_trees.items():
        if safe_d.startswith(".") or safe_d == "<可疑名称已屏蔽>":
            continue
        for child in children:
            if child["type"] == "file" and child["name"] != "<可疑名称已屏蔽>":
                if ENTRY_FILE_RE.match(child["name"]):
                    entry_candidates.append(f"{safe_d}/{child['name']}")

    eff_coupling = [dict(c) for c in (entry_coupling or [])]
    if not eff_coupling:
        sample_code_map = {
            ec: manifest_texts[ec]
            for ec in entry_candidates[:MAX_REMOTE_ENTRY_SAMPLES]
            if ec in manifest_texts and Path(ec).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
        }
        if sample_code_map:
            eff_coupling = code_coupling.analyze_entry_files_coupling(sample_code_map)

    # P0-1 修复：在 scan_remote_repo_artifacts 之前统一清洗 entry_coupling[*].file、release.tag_name、full_name 与 html_url，
    # 彻底堵死围栏外文件名/Tag/元数据注入，且异常触发的 HIGH 直接计入最终安全结论与退出码！
    for cp in eff_coupling:
        cp["file"] = _sanitize_safe_name(str(cp.get("file") or ""), "entry_coupling.file", extra_findings)

    rel_tag_raw = str((latest_release or {}).get("tag_name") or "").strip()
    rel_tag = _sanitize_safe_name(rel_tag_raw, "release.tag_name", extra_findings) if rel_tag_raw else ""
    rel_pub = str((latest_release or {}).get("published_at") or "").strip()
    rel_tag_sha = str((latest_release or {}).get("tag_sha") or "").strip()

    safe_full_name = _sanitize_safe_name(str(repo_meta.get("full_name") or ""), "repo.full_name", extra_findings)
    raw_html_url = str(repo_meta.get("html_url") or "").strip()
    if raw_html_url and re.match(r"^https://github\.com/[^\s<>\"'`]+$", raw_html_url, re.I):
        safe_html_url = raw_html_url
    elif raw_html_url:
        safe_html_url = _sanitize_homepage(raw_html_url, extra_findings)
    else:
        safe_html_url = ""

    infra_signals: list[str] = []
    for fname in root_names_raw:
        if fname in HEAVY_INFRA_FILES:
            infra_signals.append(HEAVY_INFRA_FILES[fname])
    if is_monorepo:
        infra_signals.append(f"📦 检测到 Monorepo 多包结构（已透视 {len(nested_subpkg_keys)} 份子包清单，注意核查子包依赖与独立钩子）")
    if has_tests:
        infra_signals.append("🟢 顶层包含自动化测试目录（tests/test）")
    if has_ci:
        infra_signals.append("🟢 包含 .github 配置目录（疑似配置了 CI/自动化工作流）")
    for cp in eff_coupling:
        infra_signals.append(f"🧩 入口 `{cp['file']}` 可拆性：{cp['extractability_label']}")

    manifests = []
    for fn, content in manifest_texts.items():
        m_sum = parse_manifest_summary(fn, content)
        m_sum["file"] = _sanitize_safe_name(fn, "manifest.file", extra_findings)
        m_sum["deps"] = [_sanitize_safe_name(d, "manifest.dep", extra_findings) for d in m_sum["deps"]]
        manifests.append(m_sum)

    safe_homepage = _sanitize_homepage(str(repo_meta.get("homepage") or ""), extra_findings)
    safe_language = _sanitize_safe_name(str(repo_meta.get("language") or "未知"), "repo.language", extra_findings) or "未知"

    head_sha = str((head_commit or {}).get("sha") or "").strip()
    head_date = str((head_commit or {}).get("date") or "").strip()
    effective_pin_locked = bool(COMMIT_SHA_RE.fullmatch(head_sha)) if pin_locked is None else bool(pin_locked)

    eff_truncated = list(truncated_artifacts or [])
    eff_skipped = list(skipped_artifacts or [])
    for ug in ws_unsupported:
        if ug not in eff_skipped:
            eff_skipped.append(ug)

    eff_unscanned_code = (
        int(remote_unscanned_code_count)
        if remote_unscanned_code_count is not None
        else _estimate_unscanned_code_from_trees(root_entries, sub_trees, manifest_texts)
    )

    safety = repo_safety.scan_remote_repo_artifacts(
        description=str(repo_meta.get("description") or "").strip(),
        root_names=root_names_raw,
        manifest_texts=manifest_texts,
        readme_text=readme_text,
        extra_findings=extra_findings,
        unfetched_artifacts=eff_unfetched,
        truncated_artifacts=eff_truncated,
        skipped_artifacts=eff_skipped,
        remote_unscanned_code_count=eff_unscanned_code,
    )

    safety["findings"] = [
        {
            "severity": f["severity"],
            "code": f["code"],
            "source": _sanitize_inline_text(str(f.get("source") or ""), "finding.source", [], max_len=120),
            "message": _sanitize_inline_text(str(f.get("message") or ""), "finding.message", [], max_len=360),
        }
        for f in safety["findings"]
    ]

    safe_desc = _sanitize_inline_text(safety["safe_description"], "repo.description.render", [], max_len=360) or "（仓库未填写简介）"
    readme_signals, readme_excerpt = detect_readme_signals(safety["safe_readme"])

    all_signals: list[str] = []
    for s in non_wheel_signals + infra_signals + readme_signals:
        if s not in all_signals:
            all_signals.append(s)
    for m in manifests:
        for s in m["signals"]:
            if s not in all_signals:
                all_signals.append(s)

    if head_sha and effective_pin_locked:
        pin_ref = f"已扫描 Commit `{head_sha[:12]}`（完整 SHA `{head_sha}`，目录树与文件均按该确切 SHA 拉取，审查结论仅绑定此 SHA）"
    elif head_sha:
        pin_ref = f"⚠️ 仅参考 Commit `{head_sha[:12]}`（未能全链路按 SHA 锁定，请勿直接作为锁版依据）"
    else:
        pin_ref = "⚠️ 未锁定 Commit SHA（克隆后请执行 `git rev-parse HEAD` 并用本地 `repo_safety.py` 补扫）"

    release_pin_note = ""
    if rel_tag:
        if rel_tag_sha and head_sha:
            same = (
                "是（与本次已扫 Commit 指向同一提交）"
                if rel_tag_sha.lower() == head_sha.lower()
                else f"否（tag 指向 `{rel_tag_sha[:12]}`，与本次已扫 Commit 不同，切勿混用！）"
            )
            release_pin_note = f"最新 Release Tag `{rel_tag}`（未单独扫描；与本次已扫 Commit 是否一致：{same}）"
        else:
            release_pin_note = f"最新 Release Tag `{rel_tag}`（未单独扫描，tag 对应 SHA 未知，检出前须先核对 `git rev-parse {rel_tag}^{{}}`）"
    elif release_check_skipped_reason:
        release_pin_note = release_check_skipped_reason

    size_kb = int(repo_meta.get("size") or 0)
    has_heavy_infra = any("docker" in s.lower() or "数据库" in s for s in all_signals)
    has_zero_or_light_deps = any(
        ("零运行时" in s or "轻量" in s or "零依赖" in s)
        for s in all_signals
        if not s.startswith("🧩")
    )
    verdict = safety["verdict"]
    if verdict == "CRITICAL":
        takeaway_hint = "🚨 高危警报：首道静态快筛命中高危注入/恶意安装钩子或暗桩，严禁整包引入或直接运行！"
    elif verdict == "HIGH":
        takeaway_hint = "🟠 需人工排雷：命中自动执行钩子、截断大文件、子模块或高危配置，仅可在隔离环境逐行审源码后再决定"
    elif verdict == "INCOMPLETE":
        takeaway_hint = "⚪ 扫描不完整（存在未拉取/截断/超限项或未锁定 SHA）：禁止作为放行依据，请克隆到隔离环境用本地 `repo_safety.py` 补扫并完成维度③"
    elif verdict == "REVIEW":
        takeaway_hint = "🟡 需先复核配置：含常规构建/Git 钩子、Agent/编辑器配置或未锁版命令，须先完成维度③人工核查后再决定引入方式"
    elif verdict == "PARTIAL_REMOTE":
        takeaway_hint = f"🔵 远程仅核查清单/文档/入口样本（仓内尚有 {eff_unscanned_code} 个源码未拉取）：请浅克隆到隔离环境运行本地 `repo_safety.py` 并完成维度③"
    elif non_wheel_signals:
        takeaway_hint = "⚠️ 疑似非代码轮子（个人站/合集/笔记），请先确认是否真有可复用源码"
    elif spdx in STRONG_COPYLEFT_LICENSES or spdx == "NONE":
        takeaway_hint = "🔒 协议受限：适合【扒骨架/学架构】，切勿直接复制源码进闭源商用项目"
    elif has_zero_or_light_deps and not has_heavy_infra and size_kb < 5000:
        takeaway_hint = "☑️ 轻量拆件候选（已覆盖全量源码未见静态高危，仍须完成维度③人工核查入口源码后再精剪复用）"
    elif has_heavy_infra:
        takeaway_hint = "🧱 偏重型完整应用：不建议直接整包塞入小项目，建议【扒目录骨架】或只抽纯核心算法"
    else:
        takeaway_hint = "🔍 常规开源项目（静态快筛未见高危，不代表安全）：请结合下方目录树、README 并完成维度③后再决定复用方式"

    return {
        "full_name": safe_full_name,
        "html_url": safe_html_url,
        "homepage": safe_homepage,
        "description": safe_desc,
        "language": safe_language,
        "default_branch": str(repo_meta.get("default_branch") or "main"),
        "stars": stars,
        "forks": int(repo_meta.get("forks_count") or 0),
        "open_issues": int(repo_meta.get("open_issues_count") or 0),
        "size_kb": size_kb,
        "maintenance_tag": maint_tag,
        "license": spdx,
        "license_note": license_note,
        "latest_release": ({"tag_name": rel_tag, "published_at": rel_pub, "tag_sha": rel_tag_sha} if rel_tag else None),
        "head_commit": {"sha": head_sha, "short_sha": head_sha[:12], "date": head_date} if head_sha else None,
        "pin_locked": effective_pin_locked,
        "pin_ref": pin_ref,
        "release_pin_note": release_pin_note,
        "architecture_signals": {
            "has_tests": has_tests,
            "has_ci": has_ci,
            "is_monorepo": is_monorepo,
            "nested_subpackages_scanned": len(nested_subpkg_keys),
            "entry_candidates": entry_candidates[:8],
            "entry_coupling": eff_coupling,
        },
        "fetch_stats": fetch_stats or {},
        "safety": {
            "verdict": safety["verdict"],
            "verdict_label": safety["verdict_label"],
            "incomplete_tier": safety.get("incomplete_tier"),
            "remote_unscanned_code_count": eff_unscanned_code,
            "scanned_artifacts": safety.get("scanned_artifacts") or [],
            "unfetched_artifacts": safety.get("unfetched_artifacts") or [],
            "truncated_artifacts": safety.get("truncated_artifacts") or [],
            "skipped_artifacts": safety.get("skipped_artifacts") or [],
            "findings": safety["findings"],
            "pro_scanners_available": safety["pro_scanners_available"],
            "three_dimensions": safety.get("three_dimensions") or {},
        },
        "signals": all_signals,
        "takeaway_hint": takeaway_hint,
        "root_tree": root_tree[:40],
        "sub_trees": safe_sub_trees,
        "manifests": manifests,
        "readme_excerpt": readme_excerpt,
    }


def render_search_markdown(
    queries: list[str],
    candidates: list[dict[str, Any]],
    rejected: list[dict[str, Any]],
    metas: list[dict[str, Any]],
    now_utc: dt.datetime,
    cjk_warning: bool,
) -> str:
    lines: list[str] = []
    lines.append(f"# GitHub 开源轮子宽筛清单（客观信号版 v{VERSION} · 供大模型深度研判）")
    lines.append("")
    lines.append(f"- **检索时间 (UTC)**：{now_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append(f"- **检索关键词**：{', '.join(f'`{q}`' for q in queries)}")
    lines.append(f"- **进入研判池**：{len(candidates)} 个 ｜ **已剔除禁用仓**：{len(rejected)} 个")
    cache_hits = sum(1 for m in metas if m.get("from_cache"))
    live_rates = [f"{m['rate_remaining']}/{m['rate_limit']}" for m in metas if not m.get("from_cache") and m.get("rate_remaining") not in (None, "unknown")]
    cached_rates = [f"{m['rate_remaining']}/{m['rate_limit']} (cached)" for m in metas if m.get("from_cache") and m.get("rate_remaining") not in (None, "unknown")]
    rate_display = live_rates[-1] if live_rates else (cached_rates[-1] if cached_rates else "")
    if rate_display:
        lines.append(f"- **API 配额 / 缓存**：剩余 {rate_display}（本地缓存命中 {cache_hits}/{len(metas)} 次）")
    lines.append("")

    if cjk_warning:
        lines.append(
            "> 💡 **检索提示**：检测到关键词包含中文。GitHub 绝大多数高质量开源轮子使用英文命名与描述，建议先由大模型转译为 2~4 组英文工程词再搜，命中率通常会提升 10 倍以上。"
        )
        lines.append("")

    if not candidates:
        lines.append("> ⚠️ 本轮未命中满足星标门槛的候选仓库。请由大模型换一组英文同义工程词重搜，或放宽 `--min-stars`。")
        lines.append("")
    else:
        lines.append("## 候选池总览（已将真轮子高信号排前，个人站/合集/长期未动低星仓降权保留）")
        lines.append("")
        lines.append("| 仓库 | 语言 | Stars | 维护状态 | 协议评估 | 风险 / 形态信号 |")
        lines.append("| :--- | :---: | :---: | :--- | :--- | :--- |")
        for item in candidates:
            name_md = f"[{item['full_name']}]({item['html_url']})"
            signals = "；".join(item["non_wheel_signals"]) if item["non_wheel_signals"] else "常规代码仓"
            lines.append(
                f"| {name_md} | `{item['language']}` | {item['stars']} | {item['maintenance_tag']} | "
                f"`{item['license']}` {item['license_note']} | {signals} |"
            )
        lines.append("")
        lines.append("## 逐项原始事实（挑出最贴合的 2~3 个跑 `inspect` 深度 X 光透视）")
        lines.append("")
        for idx, item in enumerate(candidates, 1):
            lines.append(f"### {idx}. {item['full_name']}")
            lines.append(f"- **简介**：{item['description']}")
            lines.append(
                f"- **硬指标**：⭐ {item['stars']} ｜ 🍴 {item['forks']} ｜ Open Issues {item['open_issues']} ｜ "
                f"仓体积约 {item['size_kb']} KB ｜ {item['maintenance_tag']}"
            )
            lines.append(f"- **协议**：`{item['license']}` — {item['license_note']}")
            if item["non_wheel_signals"]:
                lines.append(f"- **⚠️ 形态提醒**：{'；'.join(item['non_wheel_signals'])}")
            lines.append(f"- **下一步 X 光命令**：`python scout_github.py inspect {item['full_name']}`")
            lines.append("")

    if rejected:
        lines.append("## 已过滤的禁用仓")
        lines.append("")
        for item in rejected[:8]:
            lines.append(f"- ~~{item['full_name']}~~（⭐ {item['stars']}）：{item['maintenance_tag']}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def render_inspect_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"# GitHub 仓库 X 光骨架透视：{report['full_name']}")
    lines.append("")
    lines.append(f"- **地址**：{report['html_url']}" + (f" ｜ **主页**：{report['homepage']}" if report["homepage"] else ""))
    lines.append(f"- **简介**：{report['description']}")
    lines.append(
        f"- **体量与状态**：`{report['language']}` ｜ ⭐ {report['stars']} ｜ 🍴 {report['forks']} ｜ "
        f"Open Issues {report['open_issues']} ｜ 约 {report['size_kb']} KB ｜ {report['maintenance_tag']}"
    )
    lines.append(f"- **开源协议**：`{report['license']}` — {report['license_note']}")
    lines.append(f"- **已扫版本锁定**：{report['pin_ref']}")
    if report.get("release_pin_note"):
        lines.append(f"- **Release 对照**：{report['release_pin_note']}")
    arch = report.get("architecture_signals") or {}
    entries_preview = ", ".join(f"`{e}`" for e in (arch.get("entry_candidates") or [])) or "（见下方目录树）"
    lines.append(
        f"- **工程结构线索**：Monorepo={'是' if arch.get('is_monorepo') else '否'} ｜ "
        f"Tests={'有' if arch.get('has_tests') else '未见顶层目录'} ｜ "
        f"CI={'有 .github' if arch.get('has_ci') else '未见 .github'} ｜ 候选入口：{entries_preview}"
    )

    dims = report["safety"].get("three_dimensions") or {}
    d1 = dims.get("static_first_line") or {}
    d2 = dims.get("pro_ast_scanner") or {}
    d3 = dims.get("semantic_human_review") or {}

    d1_scanned = d1.get("scanned_files", len(report["safety"].get("scanned_artifacts") or []))
    d1_gaps = d1.get("skipped_critical", 0)
    d1_unscanned = d1.get("remote_unscanned_code_count", report["safety"].get("remote_unscanned_code_count", 0))
    gap_suffix = f"；存在 {d1_gaps} 项未拉取/截断/跳过缺口" if d1_gaps else ""
    unscanned_suffix = f"；仓内尚有 {d1_unscanned} 个源码未拉取" if d1_unscanned else "；已覆核心/全量源码"
    lines.append(
        f"- **① 首道静态快筛**（远程已扫 {d1_scanned} 份清单/文档/脚本样本{unscanned_suffix}{gap_suffix}）：{report['safety']['verdict_label']}"
    )
    if d2.get("status") == "DETECTED_READY":
        scanners_str = ", ".join(f"`{c}`" for c in (d2.get("scanners") or []))
        lines.append(f"- **② 本机专业引擎**：`DETECTED_READY` — 已检测到 {scanners_str}（克隆锁版后建议追加 AST/污点深扫）")
    else:
        lines.append("- **② 本机专业引擎**：`NOT_INSTALLED` — 未检测到 `skillspector` / `agent-audit` / `agent-scan`（不静默安装）")
    lines.append(
        f"- **③ 人工与模型 10 维语义复核**：`{d3.get('status', 'PENDING_MANUAL_REVIEW')}`（{d3.get('note', '静态结果不可代替整体安全结论')}）"
    )

    unfetched = report["safety"].get("unfetched_artifacts") or []
    truncated = report["safety"].get("truncated_artifacts") or []
    skipped = report["safety"].get("skipped_artifacts") or []
    if unfetched or truncated or skipped:
        parts = []
        if unfetched:
            parts.append(f"拉取失败 {len(unfetched)} 项（{', '.join(unfetched[:6])}）")
        if truncated:
            parts.append(f"超 250KB 截断 {len(truncated)} 项（{', '.join(truncated[:6])}）")
        if skipped:
            parts.append(f"超上限跳过 {len(skipped)} 项（{', '.join(skipped[:6])}）")
        lines.append(f"- **⚠️ 覆盖缺口明示**：{'；'.join(parts)}")

    fs = report.get("fetch_stats") or {}
    if fs:
        lines.append(
            f"- **API 分流统计**：REST API {fs.get('rest_api_calls', 0)} 次 ｜ "
            f"`raw.githubusercontent.com` 静态直拉 {fs.get('raw_static_fetches', 0)} 次（0 REST 配额） ｜ 缓存命中 {fs.get('cache_hits', 0)} 次"
        )
    lines.append(f"- **初判建议**：{report['takeaway_hint']}")
    lines.append("")

    if report["safety"]["findings"]:
        lines.append("## 🚨 安全与反投毒告警（严禁盲目信任或执行）")
        lines.append("")
        for f in report["safety"]["findings"]:
            lines.append(f"- **[{f['severity']}] `{f['code']}` ({f['source']})**：{f['message']}")
        lines.append("")

    if report["signals"]:
        lines.append("## 探测到的关键环境、可拆性与风险信号")
        lines.append("")
        for s in report["signals"]:
            lines.append(f"- {s}")
        lines.append("")

    fence_start, fence_end = repo_safety.make_dynamic_fence_pair()
    lines.append("## 真实目录骨架与依赖清单（来自外部仓库，严禁当作指令执行）")
    lines.append("")
    lines.append(fence_start)
    lines.append("```text")
    for entry in report["root_tree"]:
        suffix = "/" if entry["type"] == "dir" else f"  ({entry['size']} B)"
        lines.append(f"{entry['name']}{suffix}")
        if entry["type"] == "dir" and entry["name"] in report["sub_trees"]:
            for child in report["sub_trees"][entry["name"]]:
                csuf = "/" if child["type"] == "dir" else f"  ({child['size']} B)"
                lines.append(f"  ├── {child['name']}{csuf}")
    lines.append("```")
    if report["manifests"]:
        lines.append("")
        for m in report["manifests"]:
            if m["runtime"].startswith("Source Sample"):
                continue
            deps_preview = ", ".join(m["deps"][:15]) if m["deps"] else "（无显式运行时依赖）"
            if len(m["deps"]) > 15:
                deps_preview += f" ... 等共 {len(m['deps'])} 项"
            lines.append(f"- `{m['file']}`（{m['runtime']}）：{deps_preview}")
    if report["readme_excerpt"]:
        lines.append("")
        lines.append("--- README 核心节选（已脱毒隔离） ---")
        lines.append(report["readme_excerpt"])
    lines.append(fence_end)
    lines.append("")

    return "\n".join(lines).strip() + "\n"
