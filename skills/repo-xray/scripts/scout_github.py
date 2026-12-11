#!/usr/bin/env python3
"""
scout_github.py — repo-xray v2.0.0 零依赖免 Token GitHub 开源轮子「宽筛 · 对比 · X光透视 · 微闭包拆件」主 CLI。

模块化架构（100% 纯标准库，零第三方依赖，零 runtime subprocess）：
  - xray_guard.py    : 最小自保壳（12位随机 Hex Nonce 围栏、隐形字符/HTML注释/提示词劫持脱毒、JSONC 剥离）
  - github_client.py : 只读 HTTPS 客户端、私有 0700 缓存（带自动 LRU GC）、search->inspect 元数据复用与递归目录树拉取
  - code_coupling.py : 全仓模块表 + tsconfig/package 路径别名解析 + BFS 最小可剥离微闭包（0 额外 REST）
  - scout_render.py  : 协议/维护态/清单解析、离线确定性分析器与 search/inspect/compare/extract 报告渲染
  - scout_github.py  : search / inspect / compare / extract 编排与 CLI 入口
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import code_coupling  # noqa: E402
import github_client  # noqa: E402
from github_client import (  # noqa: E402
    CACHE_KEY_RE,
    COMMIT_SHA_RE,
    DEFAULT_CACHE_TTL_SEC,
    GITHUB_API_BASE,
    MAX_API_JSON_BYTES,
    MAX_RAW_BYTES,
    OWNER_REPO_RE,
    RAW_GITHUB_BASE,
    USER_AGENT,
    _SameHostAuthRedirectHandler,
    cache_dir_path,
    cache_repo_meta,
    fetch_decoded_content,
    fetch_raw_text,
    fetch_recursive_tree,
    github_get_json,
    prune_cache_dir,
    read_cached_repo_meta,
    resolve_tag_commit_sha,
    validate_owner_repo,
)
from scout_render import (  # noqa: E402
    DEFAULT_MONOREPO_PARENT_DIRS,
    ENTRY_FILE_RE,
    MAX_REMOTE_ENTRY_SAMPLES,
    _extract_workspace_entries_from_pkg,
    _extract_workspace_entries_from_pnpm,
    analyze_inspection_payload,
    classify_license,
    classify_maintenance,
    detect_non_wheel_signals,
    detect_readme_signals,
    evaluate_search_repo,
    parse_manifest_summary,
    render_compare_markdown,
    render_extract_markdown,
    render_inspect_markdown,
    render_search_markdown,
)
from xray_guard import (  # noqa: E402
    IGNORED_CACHE_DIRS,
    SAFE_PATH_RE,
    SOURCE_SCRIPT_EXTS,
    VERSION,
    clean_rel_prefix,
    is_noise_non_exec_file,
)

MAX_MONOREPO_SUBPACKAGES = 12
MAX_WORKSPACE_PARENTS = 8
DEFAULT_MAX_CLOSURE_FILES = 12

ROOT_MANIFEST_FILES = (
    "package.json",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "go.mod",
    "Cargo.toml",
    "composer.json",
    "pnpm-workspace.yaml",
    "tsconfig.json",
    "jsconfig.json",
    "Makefile",
    "GNUmakefile",
    "Justfile",
    "SKILL.md",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
)
SUBPKG_PROBE_FILES = ("package.json", "pyproject.toml", "setup.py", "SKILL.md", "tsconfig.json")
SOURCE_DRILL_DIRS = ("src", "lib", "app", "core", "scripts", "components")
NOTABLE_DRILL_DIRS = (".claude", ".husky", ".devcontainer", ".vscode", ".cursor")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")

__all__ = [
    "VERSION",
    "USER_AGENT",
    "GITHUB_API_BASE",
    "RAW_GITHUB_BASE",
    "DEFAULT_CACHE_TTL_SEC",
    "MAX_RAW_BYTES",
    "MAX_API_JSON_BYTES",
    "OWNER_REPO_RE",
    "COMMIT_SHA_RE",
    "CACHE_KEY_RE",
    "_SameHostAuthRedirectHandler",
    "validate_owner_repo",
    "cache_dir_path",
    "prune_cache_dir",
    "read_cache",
    "write_cache",
    "github_get_json",
    "fetch_raw_text",
    "fetch_decoded_content",
    "fetch_recursive_tree",
    "resolve_tag_commit_sha",
    "classify_license",
    "classify_maintenance",
    "detect_non_wheel_signals",
    "detect_readme_signals",
    "evaluate_search_repo",
    "parse_manifest_summary",
    "analyze_inspection_payload",
    "render_search_markdown",
    "render_inspect_markdown",
    "render_compare_markdown",
    "render_extract_markdown",
    "_extract_workspace_entries_from_pkg",
    "_extract_workspace_entries_from_pnpm",
    "run_search",
    "run_inspect",
    "run_compare",
    "run_extract",
    "main",
]


def read_cache(cache_key: str, ttl_sec: int) -> dict[str, Any] | None:
    return github_client.read_cache(cache_key, ttl_sec, cdir=cache_dir_path())


def write_cache(cache_key: str, payload: dict[str, Any], ttl_sec: int) -> None:
    github_client.write_cache(cache_key, payload, ttl_sec, cdir=cache_dir_path())


def configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _is_safe_entry_path(path_s: str) -> bool:
    clean = clean_rel_prefix(path_s)
    if not clean or "\n" in clean or "\r" in clean or "\x00" in clean or "```" in clean or ".." in clean.split("/"):
        return False
    return bool(SAFE_PATH_RE.fullmatch(clean))


def _missing_explicit_entry_closure(entry_path: str, reason: str) -> dict[str, Any]:
    clean = clean_rel_prefix(entry_path)
    return {
        "entry": clean,
        "status": "UNKNOWN",
        "heuristic_level": "UNKNOWN",
        "heuristic_label": f"⚪ {reason}（严禁静默替换为其他入口）",
        "total_files": 0,
        "total_lines": 0,
        "closure_files": [],
        "external_deps": [],
        "unresolved_internal": [],
        "unfetched_internal": [clean] if clean else [],
        "has_dynamic_import": False,
        "truncated": False,
    }


def _xray_exit_code(report: dict[str, Any], *, strict: bool) -> int:
    gate = report.get("xray_gate") or {}
    status = str(gate.get("status") or "")
    if status == "ALERT":
        return 1
    if status == "INCOMPLETE":
        return 3
    if strict and int(gate.get("remote_unscanned_code_count") or 0) > 0:
        return 3
    return 0


def _extract_pkg_json_entries(pkg_text: str, repo_index: dict[str, Any]) -> list[str]:
    found: list[str] = []
    if not pkg_text.strip():
        return found
    try:
        pkg = json.loads(pkg_text.lstrip("\ufeff"))
    except Exception:
        return found
    if not isinstance(pkg, dict):
        return found

    raw_specs: list[str] = []
    for k in ("main", "module", "source", "browser"):
        v = pkg.get(k)
        if isinstance(v, str) and v.strip():
            raw_specs.append(v.strip())
    exports = pkg.get("exports")
    if isinstance(exports, str) and exports.strip():
        raw_specs.append(exports.strip())
    elif isinstance(exports, dict):
        dot = exports.get(".") if "." in exports else exports
        code_coupling._collect_conditional_targets(dot, raw_specs)
    bin_val = pkg.get("bin")
    if isinstance(bin_val, str) and bin_val.strip():
        raw_specs.append(bin_val.strip())
    elif isinstance(bin_val, dict):
        for bv in list(bin_val.values())[:2]:
            if isinstance(bv, str) and bv.strip():
                raw_specs.append(bv.strip())

    for spec in raw_specs:
        hit = code_coupling._match_blob_js(spec, repo_index)
        if hit and _is_safe_entry_path(hit) and hit not in found:
            found.append(hit)
    return found


def _discover_entry_candidates(
    root_entries: list[dict[str, Any]],
    sub_trees: dict[str, list[dict[str, Any]]],
    all_blobs: list[dict[str, Any]],
    manifest_texts: dict[str, str],
    repo_index: dict[str, Any],
    *,
    preferred_entry: str = "",
) -> list[str]:
    blob_lower_map: dict[str, str] = repo_index.get("blob_lower_map") or {}
    cands: list[str] = []

    def _add(p: str) -> None:
        clean = clean_rel_prefix(p)
        if not clean or not _is_safe_entry_path(clean):
            return
        if Path(clean).suffix.lower() not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
            return
        if is_noise_non_exec_file(clean):
            return
        if clean not in cands:
            cands.append(clean)

    # 1. 用户显式指定 --entry 绝对优先
    if preferred_entry:
        pref_clean = clean_rel_prefix(preferred_entry)
        resolved = blob_lower_map.get(pref_clean.lower(), pref_clean)
        _add(resolved)

    # 2. package.json 显式入口
    if "package.json" in manifest_texts:
        for p in _extract_pkg_json_entries(manifest_texts["package.json"], repo_index):
            _add(p)

    # 3. 根目录标准入口（排除 setup.py 优先业务源码，若无标准入口则取单/双源码文件如 hyalite.js）
    for e in root_entries:
        if e.get("type") != "file":
            continue
        nm = str(e.get("name") or "")
        if ENTRY_FILE_RE.match(nm) and nm.lower() != "skill.md":
            _add(nm)
    if not cands:
        root_code = [
            str(e.get("name") or "")
            for e in root_entries
            if e.get("type") == "file"
            and str(e.get("name") or "").lower() != "setup.py"
            and Path(str(e.get("name") or "")).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx"}
            and not is_noise_non_exec_file(str(e.get("name") or ""))
        ]
        for rc in root_code[:MAX_REMOTE_ENTRY_SAMPLES]:
            _add(rc)

    # 4. 二级常规源码目录（src/index.ts, lib/express.js, scripts/main.py 等）
    for dname in SOURCE_DRILL_DIRS:
        for c in sub_trees.get(dname) or []:
            if c.get("type") == "file":
                cn = str(c.get("name") or "")
                if ENTRY_FILE_RE.match(cn) and cn.lower() != "skill.md":
                    _add(f"{dname}/{cn}")

    # 5. Python src/<pkg>/__init__.py 或 <pkg>/__init__.py 与深层常见包入口（如 pallets/click、psf/requests）
    if all_blobs:
        pkg_inits: list[str] = []
        src_entries: list[str] = []
        for b in all_blobs:
            bp = clean_rel_prefix(str(b.get("path") or ""))
            parts = bp.split("/")
            if any(seg in IGNORED_CACHE_DIRS or seg.lower() in {"tests", "test", "docs", "examples", "benchmarks"} for seg in parts[:-1]):
                continue
            if len(parts) == 3 and parts[0] in {"src", "lib", "packages"} and parts[2] in {"__init__.py", "index.ts", "index.js", "main.py"}:
                pkg_inits.append(bp)
            elif len(parts) == 2 and parts[1] == "__init__.py" and not parts[0].startswith("."):
                pkg_inits.append(bp)
            elif len(parts) == 3 and parts[0] == "src" and parts[2] in {"core.py", "cli.py", "app.py", "api.py"}:
                src_entries.append(bp)
        for p in sorted(pkg_inits)[:3] + sorted(src_entries)[:2]:
            _add(p)

    return cands


def _inspect_single_repo(
    *,
    repo_arg: str | None,
    fixture_data: dict[str, Any] | None,
    timeout: int,
    token: str | None,
    cache_ttl: int,
    check_release: bool,
    now_utc: dt.datetime,
    preferred_entry: str = "",
    max_closure_files: int = DEFAULT_MAX_CLOSURE_FILES,
) -> dict[str, Any]:
    latest_release: dict[str, Any] | None = None
    head_commit: dict[str, Any] | None = None
    fetch_stats = {"rest_api_calls": 0, "raw_static_fetches": 0, "cache_hits": 0}
    unfetched_artifacts: list[str] = []
    truncated_artifacts: list[str] = []
    skipped_artifacts: list[str] = []
    monorepo_parents: list[str] = list(DEFAULT_MONOREPO_PARENT_DIRS)
    pin_locked: bool | None = None
    remote_unscanned_code_count: int | None = None
    entry_coupling: list[dict[str, Any]] | None = None
    entry_closure: dict[str, Any] | None = None
    all_blob_paths: list[str] = []
    release_check_skipped_reason = ""

    def _rest_get(url: str, *, allow_cache: bool = True) -> Any:
        try:
            data_obj, meta = github_get_json(
                url,
                timeout=timeout,
                token=token,
                cache_ttl=cache_ttl,
                allow_cache=allow_cache,
            )
        except FileNotFoundError:
            # 404 依然实际消耗了 1 次 REST 配额，诚实计入统计
            fetch_stats["rest_api_calls"] += 1
            raise
        if meta.get("from_cache"):
            fetch_stats["cache_hits"] += 1
        else:
            fetch_stats["rest_api_calls"] += 1
        return data_obj

    def _fetch_file_pinned(target_repo: str, ref: str, path_str: str, *, expected_exists: bool) -> str | None:
        txt, from_cache, status, truncated = fetch_raw_text(
            target_repo,
            ref,
            path_str,
            timeout=timeout,
            cache_ttl=cache_ttl,
            allow_cache=(not token),
        )
        if status == "ok":
            if from_cache:
                fetch_stats["cache_hits"] += 1
            else:
                fetch_stats["raw_static_fetches"] += 1
            if truncated:
                truncated_artifacts.append(path_str)
            return txt

        if token or status == "error":
            c_txt, c_cache, c_status, c_trunc = fetch_decoded_content(
                target_repo,
                path_str,
                ref,
                timeout,
                token,
                cache_ttl,
            )
            if c_cache:
                fetch_stats["cache_hits"] += 1
            elif c_status in {"ok", "not_found"}:
                fetch_stats["rest_api_calls"] += 1
            if c_status == "ok":
                if c_trunc:
                    truncated_artifacts.append(path_str)
                return c_txt
            status = c_status

        if expected_exists or status == "error":
            if path_str not in unfetched_artifacts:
                unfetched_artifacts.append(path_str)
        return None

    if fixture_data is not None:
        repo_meta = fixture_data["repo"]
        root_entries = fixture_data.get("root_entries") or []
        sub_trees = fixture_data.get("sub_trees") or {}
        manifest_texts = dict(fixture_data.get("manifests") or {})
        extra_files = dict(fixture_data.get("files") or {})
        all_offline_code = dict(manifest_texts)
        all_offline_code.update(extra_files)
        readme_text = str(fixture_data.get("readme") or "")
        latest_release = fixture_data.get("latest_release")
        head_commit = fixture_data.get("head_commit")
        unfetched_artifacts = list(fixture_data.get("unfetched_artifacts") or [])
        truncated_artifacts = list(fixture_data.get("truncated_artifacts") or [])
        skipped_artifacts = list(fixture_data.get("skipped_artifacts") or [])
        pin_locked = fixture_data.get("pin_locked")
        if "remote_unscanned_code_count" in fixture_data:
            remote_unscanned_code_count = int(fixture_data["remote_unscanned_code_count"])
        all_blob_paths = list(fixture_data.get("all_blob_paths") or sorted(all_offline_code.keys()))
        repo_index = code_coupling.build_repo_module_index(
            all_blob_paths,
            tsconfig_text=all_offline_code.get("tsconfig.json") or all_offline_code.get("jsconfig.json") or "",
            package_json_text=all_offline_code.get("package.json") or "",
        )
        all_blobs_mock = [{"path": p, "size": 0} for p in all_blob_paths]
        entry_cands = _discover_entry_candidates(
            root_entries, sub_trees, all_blobs_mock, manifest_texts, repo_index, preferred_entry=preferred_entry
        )
        pref_clean = clean_rel_prefix(preferred_entry) if preferred_entry else ""
        pref_resolved = (repo_index.get("blob_lower_map") or {}).get(pref_clean.lower(), pref_clean) if pref_clean else ""
        sampled = {ec: all_offline_code[ec] for ec in entry_cands[:MAX_REMOTE_ENTRY_SAMPLES] if ec in all_offline_code}
        try:
            if pref_clean:
                if pref_resolved in all_offline_code and Path(pref_resolved).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
                    entry_coupling = code_coupling.analyze_entry_files_coupling({pref_resolved: all_offline_code[pref_resolved]}, repo_index=repo_index)
                    entry_closure = code_coupling.trace_minimal_closure(
                        pref_resolved,
                        lambda p: all_offline_code.get(p),
                        repo_index,
                        initial_code_map=all_offline_code,
                        max_files=max(1, min(30, max_closure_files)),
                    )
                else:
                    entry_closure = _missing_explicit_entry_closure(pref_clean, "显式指定的入口文件不存在、暂不支持解析或拉取失败")
            elif sampled:
                entry_coupling = code_coupling.analyze_entry_files_coupling(sampled, repo_index=repo_index)
                primary_entry = entry_cands[0] if entry_cands and entry_cands[0] in all_offline_code else next(iter(sampled))
                entry_closure = code_coupling.trace_minimal_closure(
                    primary_entry,
                    lambda p: all_offline_code.get(p),
                    repo_index,
                    initial_code_map=all_offline_code,
                    max_files=max(1, min(30, max_closure_files)),
                )
        except Exception:
            entry_closure = _missing_explicit_entry_closure(pref_clean or (entry_cands[0] if entry_cands else "unknown"), "入口微闭包解析异常")
    else:
        target = validate_owner_repo(repo_arg or "")
        owner, repo_name = target.split("/", 1)
        q_owner = urllib.parse.quote(owner, safe="")
        q_repo = urllib.parse.quote(repo_name, safe="")
        repo_api = f"{GITHUB_API_BASE}/repos/{q_owner}/{q_repo}"

        cached_meta = read_cached_repo_meta(target, token, cache_ttl) if cache_ttl > 0 else None
        if cached_meta is not None:
            repo_meta = cached_meta
            fetch_stats["cache_hits"] += 1
        else:
            repo_meta = _rest_get(repo_api, allow_cache=False)
            if cache_ttl > 0:
                cache_repo_meta(target, repo_meta, token, cache_ttl)

        default_branch = str(repo_meta.get("default_branch") or "main")

        pinned_sha = ""
        try:
            q_branch = "/".join(urllib.parse.quote(seg, safe="") for seg in default_branch.split("/"))
            cm_obj = _rest_get(f"{repo_api}/commits/{q_branch}", allow_cache=False)
            if isinstance(cm_obj, dict) and COMMIT_SHA_RE.fullmatch(str(cm_obj.get("sha") or "")):
                pinned_sha = str(cm_obj["sha"])
                head_commit = {
                    "sha": pinned_sha,
                    "date": str(((cm_obj.get("commit") or {}).get("committer") or {}).get("date") or ""),
                }
        except Exception:
            pass

        if pinned_sha:
            pin_locked = True
            active_ref = pinned_sha
        else:
            pin_locked = False
            active_ref = default_branch
            unfetched_artifacts.append("head_commit_sha")

        root_entries = []
        sub_trees = {}
        all_blobs: list[dict[str, Any]] = []
        tree_truncated = False
        if pinned_sha:
            try:
                root_entries, sub_trees, all_blobs, tree_truncated = fetch_recursive_tree(repo_api, pinned_sha, _rest_get)
                if tree_truncated:
                    unfetched_artifacts.append("recursive_git_tree(truncated)")
            except Exception:
                # 递归树拉取失败绝不静默降级，显式记入覆盖缺口
                root_entries = []
                sub_trees = {}
                all_blobs = []
                tree_truncated = True
                unfetched_artifacts.append("recursive_git_tree(failed)")
        if not root_entries:
            try:
                q_active_ref = urllib.parse.quote(active_ref, safe="")
                raw_contents = _rest_get(f"{repo_api}/contents?ref={q_active_ref}", allow_cache=bool(pinned_sha))
                if isinstance(raw_contents, list):
                    root_entries = raw_contents
                    if len(root_entries) >= 1000:
                        tree_truncated = True
                        unfetched_artifacts.append("root_entries(>=1000 truncated)")
            except FileNotFoundError:
                unfetched_artifacts.append("empty_repository_or_no_contents")
        if not all_blobs and "full_tree_unavailable" not in unfetched_artifacts:
            unfetched_artifacts.append("full_tree_unavailable")

        if check_release:
            try:
                rel_obj = _rest_get(f"{repo_api}/releases/latest", allow_cache=False)
                if isinstance(rel_obj, dict) and rel_obj.get("tag_name"):
                    tag_nm = str(rel_obj.get("tag_name") or "")
                    tag_sha = resolve_tag_commit_sha(target, tag_nm, _rest_get)
                    latest_release = {
                        "tag_name": tag_nm,
                        "published_at": str(rel_obj.get("published_at") or ""),
                        "tag_sha": tag_sha,
                    }
            except Exception:
                pass
        else:
            release_check_skipped_reason = "默认跳过 Release Tag 核对以将 REST 控制在 3 次（可加 `--check-release` 显式开启）"

        all_blob_paths = [str(b["path"]) for b in all_blobs]
        blob_path_set = set(all_blob_paths)

        root_map_lower: dict[str, list[str]] = {}
        for e in root_entries:
            nm = str(e.get("name") or "")
            if nm:
                root_map_lower.setdefault(nm.lower(), []).append(nm)
        root_dirs = {str(e.get("name") or "") for e in root_entries if e.get("type") == "dir"}

        manifest_texts: dict[str, str] = {}
        for mf in ROOT_MANIFEST_FILES:
            actuals = root_map_lower.get(mf.lower()) or []
            if actuals:
                for actual in actuals:
                    txt = _fetch_file_pinned(target, active_ref, actual, expected_exists=True)
                    if txt is not None:
                        manifest_texts[actual] = txt
            elif tree_truncated and mf in {"package.json", "pyproject.toml", "setup.py", "tsconfig.json", "SKILL.md"}:
                txt = _fetch_file_pinned(target, active_ref, mf, expected_exists=False)
                if txt is not None:
                    manifest_texts[mf] = txt

        direct_workspace_pkgs: list[str] = []
        for key_ws, fn_ws in (
            ("package.json", _extract_workspace_entries_from_pkg),
            ("pnpm-workspace.yaml", _extract_workspace_entries_from_pnpm),
        ):
            if key_ws in manifest_texts:
                p_ws, d_ws, u_ws = fn_ws(manifest_texts[key_ws])
                for p in p_ws:
                    if p not in monorepo_parents:
                        if len(monorepo_parents) < MAX_WORKSPACE_PARENTS:
                            monorepo_parents.append(p)
                        else:
                            skipped_artifacts.append(f"{p}/ (超过 {MAX_WORKSPACE_PARENTS} 个 workspace 父目录上限)")
                for d in d_ws:
                    if d not in direct_workspace_pkgs:
                        direct_workspace_pkgs.append(d)
                skipped_artifacts.extend(u_ws)

        subpkg_prefixes: list[str] = []
        for d_pkg in direct_workspace_pkgs:
            if d_pkg in root_dirs and d_pkg not in subpkg_prefixes:
                subpkg_prefixes.append(d_pkg)
        for parent_dir in monorepo_parents:
            for child in sub_trees.get(parent_dir) or []:
                if child.get("type") == "dir":
                    cname = str(child.get("name") or "")
                    if cname and SAFE_PATH_RE.fullmatch(cname):
                        subpkg_prefixes.append(f"{parent_dir}/{cname}")

        for idx_sp, prefix in enumerate(subpkg_prefixes):
            if idx_sp >= MAX_MONOREPO_SUBPACKAGES:
                skipped_artifacts.append(f"{prefix}/ (超过 {MAX_MONOREPO_SUBPACKAGES} 个子包上限)")
                continue
            for pf in SUBPKG_PROBE_FILES:
                rel_p = f"{prefix}/{pf}"
                if rel_p in blob_path_set or tree_truncated:
                    txt = _fetch_file_pinned(target, active_ref, rel_p, expected_exists=(rel_p in blob_path_set))
                    if txt is not None:
                        manifest_texts[rel_p] = txt

        readme_text = ""
        readme_actuals: list[str] = []
        for low_key in ("readme.md", "readme.rst", "readme.txt"):
            readme_actuals.extend(root_map_lower.get(low_key) or [])
        failed_readmes: list[str] = []
        for rcand in readme_actuals[:2]:
            txt = _fetch_file_pinned(target, active_ref, rcand, expected_exists=False)
            if txt is not None:
                readme_text = txt
                break
            failed_readmes.append(rcand)
        if not readme_text and failed_readmes:
            for fr in failed_readmes:
                if fr not in unfetched_artifacts:
                    unfetched_artifacts.append(fr)

        # 建立全仓模块表 + tsconfig/package 别名索引，驱动入口耦合度与 BFS 最小可剥离微闭包（0 额外 REST）
        repo_index = code_coupling.build_repo_module_index(
            all_blob_paths,
            tsconfig_text=manifest_texts.get("tsconfig.json") or manifest_texts.get("jsconfig.json") or "",
            package_json_text=manifest_texts.get("package.json") or "",
        )
        entry_code_candidates = _discover_entry_candidates(
            root_entries, sub_trees, all_blobs, manifest_texts, repo_index, preferred_entry=preferred_entry
        )

        fetched_code_cache: dict[str, str] = {
            k: v for k, v in manifest_texts.items() if Path(k).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
        }

        def _fetch_closure_file(path_str: str) -> str | None:
            clean = clean_rel_prefix(path_str)
            if clean in fetched_code_cache:
                return fetched_code_cache[clean]
            if not _is_safe_entry_path(clean):
                return None
            txt = _fetch_file_pinned(target, active_ref, clean, expected_exists=(clean in blob_path_set or not all_blobs))
            if txt is not None:
                fetched_code_cache[clean] = txt
            return txt

        pref_clean = clean_rel_prefix(preferred_entry) if preferred_entry else ""
        pref_resolved = (repo_index.get("blob_lower_map") or {}).get(pref_clean.lower(), pref_clean) if pref_clean else ""

        sampled_entry_code: dict[str, str] = {}
        try:
            if pref_clean:
                # 显式指定 --entry 时严禁静默回退到其他入口！
                if Path(pref_resolved).suffix.lower() not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
                    entry_closure = _missing_explicit_entry_closure(pref_clean, "显式指定的入口文件后缀暂不支持微闭包解析")
                elif all_blobs and pref_resolved not in blob_path_set:
                    entry_closure = _missing_explicit_entry_closure(pref_clean, "显式指定的入口文件在锁版仓库目录树中不存在")
                else:
                    txt = _fetch_closure_file(pref_resolved)
                    if txt is not None:
                        sampled_entry_code[pref_resolved] = txt
                        manifest_texts.setdefault(pref_resolved, txt)
                        entry_coupling = code_coupling.analyze_entry_files_coupling(sampled_entry_code, repo_index=repo_index)
                        entry_closure = code_coupling.trace_minimal_closure(
                            pref_resolved,
                            _fetch_closure_file,
                            repo_index,
                            initial_code_map=fetched_code_cache,
                            max_files=max(1, min(30, max_closure_files)),
                        )
                    else:
                        entry_closure = _missing_explicit_entry_closure(pref_clean, "显式指定的入口文件拉取失败")
            else:
                for ec in entry_code_candidates:
                    if len(sampled_entry_code) >= MAX_REMOTE_ENTRY_SAMPLES:
                        break
                    txt = _fetch_closure_file(ec)
                    if txt is not None:
                        sampled_entry_code[ec] = txt
                        manifest_texts.setdefault(ec, txt)
                if sampled_entry_code:
                    entry_coupling = code_coupling.analyze_entry_files_coupling(sampled_entry_code, repo_index=repo_index)
                    primary_entry = entry_code_candidates[0] if entry_code_candidates[0] in sampled_entry_code else next(iter(sampled_entry_code))
                    entry_closure = code_coupling.trace_minimal_closure(
                        primary_entry,
                        _fetch_closure_file,
                        repo_index,
                        initial_code_map=fetched_code_cache,
                        max_files=max(1, min(30, max_closure_files)),
                    )
            if entry_closure:
                for cf in entry_closure.get("closure_files") or []:
                    p_cf = cf["path"]
                    if p_cf in fetched_code_cache:
                        manifest_texts.setdefault(p_cf, fetched_code_cache[p_cf])
        except Exception:
            entry_closure = _missing_explicit_entry_closure(pref_clean or (entry_code_candidates[0] if entry_code_candidates else "unknown"), "入口微闭包解析异常")

        if all_blobs:
            fetched_low = {k.replace("\\", "/").lower() for k in manifest_texts}
            unscanned_cnt = 0
            for b in all_blobs:
                bp = b["path"]
                parts = bp.split("/")
                if any(seg in IGNORED_CACHE_DIRS for seg in parts[:-1]):
                    continue
                if is_noise_non_exec_file(bp):
                    continue
                if Path(bp).suffix.lower() in SOURCE_SCRIPT_EXTS and bp.lower() not in fetched_low:
                    unscanned_cnt += 1
            remote_unscanned_code_count = unscanned_cnt

        keep_dirs = set(NOTABLE_DRILL_DIRS) | set(monorepo_parents)
        src_kept = 0
        for d in SOURCE_DRILL_DIRS:
            if d in sub_trees and d not in keep_dirs and src_kept < 2:
                keep_dirs.add(d)
                src_kept += 1
        sub_trees = {k: v for k, v in sub_trees.items() if k in keep_dirs}

    return analyze_inspection_payload(
        repo_meta,
        root_entries,
        sub_trees,
        manifest_texts,
        readme_text,
        now_utc,
        latest_release=latest_release,
        head_commit=head_commit,
        fetch_stats=fetch_stats if fixture_data is None else None,
        unfetched_artifacts=unfetched_artifacts,
        truncated_artifacts=truncated_artifacts,
        skipped_artifacts=skipped_artifacts,
        monorepo_parents=monorepo_parents,
        pin_locked=pin_locked,
        remote_unscanned_code_count=remote_unscanned_code_count,
        entry_coupling=entry_coupling,
        entry_closure=entry_closure,
        all_blob_paths=all_blob_paths,
        release_check_skipped_reason=release_check_skipped_reason,
    )


def run_search(args: argparse.Namespace) -> int:
    if not args.fixture and not args.query:
        print("[ERROR] search 模式请至少提供一个 --query 关键词（或通过 --fixture 指定离线测试数据）。", file=sys.stderr)
        return 2

    now_utc = dt.datetime.now(dt.timezone.utc)
    token = os.environ.get("GITHUB_TOKEN", "").strip() or None
    cache_ttl = 0 if args.no_cache else args.cache_ttl

    raw_by_name: dict[str, dict[str, Any]] = {}
    matched_by_name: dict[str, list[str]] = {}
    metas: list[dict[str, Any]] = []
    queries = list(args.query)
    cjk_warning = any(CJK_RE.search(q) for q in queries)

    try:
        if args.fixture:
            parsed = json.loads(Path(args.fixture).read_text(encoding="utf-8"))
            items = parsed if isinstance(parsed, list) else list(parsed.get("items") or [])
            metas.append({"query": f"fixture:{args.fixture}", "from_cache": False, "rate_remaining": "offline", "rate_limit": "offline"})
            q_label = queries[0] if queries else Path(args.fixture).name
            if not queries:
                queries = [q_label]
            for repo in items:
                fn = str(repo.get("full_name") or "").strip()
                if fn:
                    raw_by_name[fn] = repo
                    matched_by_name.setdefault(fn, []).append(q_label)
        else:
            for q in queries:
                eff_q = q.strip()
                if args.min_stars > 0 and "stars:" not in eff_q:
                    eff_q = f"{eff_q} stars:>={args.min_stars}"
                qparams: dict[str, Any] = {"q": eff_q, "order": "desc", "per_page": max(1, min(30, args.per_query))}
                if args.sort and args.sort != "best-match":
                    qparams["sort"] = args.sort
                url = f"{GITHUB_API_BASE}/search/repositories?{urllib.parse.urlencode(qparams)}"
                data, meta = github_get_json(url, timeout=args.timeout, token=token, cache_ttl=cache_ttl)
                metas.append(meta)
                for repo in list(data.get("items") or []):
                    fn = str(repo.get("full_name") or "").strip()
                    if not fn:
                        continue
                    raw_by_name[fn] = repo
                    matched_by_name.setdefault(fn, [])
                    if q not in matched_by_name[fn]:
                        matched_by_name[fn].append(q)
                    if cache_ttl > 0:
                        cache_repo_meta(fn, repo, token, cache_ttl)
    except Exception as exc:
        print(f"[ERROR] 探矿宽筛失败：{exc}", file=sys.stderr)
        return 2

    evaluated = [
        evaluate_search_repo(repo, now_utc, matched_by_name.get(fn, []))
        for fn, repo in raw_by_name.items()
        if int(repo.get("stargazers_count") or 0) >= args.min_stars
    ]
    candidates = [x for x in evaluated if not x["hard_reject"]]
    rejected = [x for x in evaluated if x["hard_reject"]]

    candidates.sort(key=lambda x: (x["tier"], -len(x["matched_queries"]), -x["stars"]))
    rejected.sort(key=lambda x: x["stars"], reverse=True)
    candidates = candidates[: max(1, args.limit)]

    if args.format == "json":
        output = json.dumps(
            {
                "mode": "search",
                "generated_at_utc": now_utc.isoformat(),
                "queries": queries,
                "cjk_warning": cjk_warning,
                "metas": metas,
                "candidates": candidates,
                "rejected": rejected,
            },
            ensure_ascii=False,
            indent=2,
        ) + "\n"
    else:
        output = render_search_markdown(queries, candidates, rejected, metas, now_utc, cjk_warning)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


def run_inspect(args: argparse.Namespace) -> int:
    now_utc = dt.datetime.now(dt.timezone.utc)
    token = os.environ.get("GITHUB_TOKEN", "").strip() or None
    cache_ttl = 0 if args.no_cache else args.cache_ttl
    try:
        fixture_data = json.loads(Path(args.fixture).read_text(encoding="utf-8")) if args.fixture else None
        report = _inspect_single_repo(
            repo_arg=args.repo,
            fixture_data=fixture_data,
            timeout=args.timeout,
            token=token,
            cache_ttl=cache_ttl,
            check_release=bool(getattr(args, "check_release", False)),
            now_utc=now_utc,
            preferred_entry=str(getattr(args, "entry", "") or ""),
            max_closure_files=int(getattr(args, "max_closure_files", DEFAULT_MAX_CLOSURE_FILES)),
        )
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[ERROR] 仓库 X 光透视失败：{exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        output = json.dumps({"mode": "inspect", "generated_at_utc": now_utc.isoformat(), "report": report}, ensure_ascii=False, indent=2) + "\n"
    else:
        output = render_inspect_markdown(report)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return _xray_exit_code(report, strict=bool(getattr(args, "strict", False)))


def run_compare(args: argparse.Namespace) -> int:
    now_utc = dt.datetime.now(dt.timezone.utc)
    token = os.environ.get("GITHUB_TOKEN", "").strip() or None
    cache_ttl = 0 if args.no_cache else args.cache_ttl
    max_cf = int(getattr(args, "max_closure_files", DEFAULT_MAX_CLOSURE_FILES))

    reports: list[dict[str, Any]] = []
    errors: list[str] = []

    if args.fixture:
        try:
            raw = json.loads(Path(args.fixture).read_text(encoding="utf-8"))
            items = raw if isinstance(raw, list) else list(raw.get("repos") or [])
            if len(items) < 2 or len(items) > 4:
                print("[ERROR] compare 离线 fixture 需包含 2~4 个仓库对象。", file=sys.stderr)
                return 2
            for item in items:
                reports.append(
                    _inspect_single_repo(
                        repo_arg=None,
                        fixture_data=item,
                        timeout=args.timeout,
                        token=token,
                        cache_ttl=cache_ttl,
                        check_release=False,
                        now_utc=now_utc,
                        max_closure_files=max_cf,
                    )
                )
        except Exception as exc:
            print(f"[ERROR] compare 离线加载失败：{exc}", file=sys.stderr)
            return 2
    else:
        targets = list(args.repos or [])
        if len(targets) < 2 or len(targets) > 4:
            print("[ERROR] compare 模式请提供 2~4 个仓库（例如：compare owner1/repo1 owner2/repo2）。", file=sys.stderr)
            return 2
        for repo_arg in targets:
            try:
                reports.append(
                    _inspect_single_repo(
                        repo_arg=repo_arg,
                        fixture_data=None,
                        timeout=args.timeout,
                        token=token,
                        cache_ttl=cache_ttl,
                        check_release=bool(getattr(args, "check_release", False)),
                        now_utc=now_utc,
                        max_closure_files=max_cf,
                    )
                )
            except Exception as exc:
                errors.append(f"{repo_arg}: {exc}")

    if not reports:
        print(f"[ERROR] 所有对比仓库均拉取失败：{'; '.join(errors)}", file=sys.stderr)
        return 2

    if args.format == "json":
        output = json.dumps(
            {"mode": "compare", "generated_at_utc": now_utc.isoformat(), "reports": reports, "errors": errors},
            ensure_ascii=False,
            indent=2,
        ) + "\n"
    else:
        output = render_compare_markdown(reports, errors=errors)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    if any((r.get("xray_gate") or {}).get("status") == "ALERT" for r in reports):
        return 1
    if errors or any((r.get("xray_gate") or {}).get("status") == "INCOMPLETE" for r in reports):
        return 3
    return 0


def run_extract(args: argparse.Namespace) -> int:
    now_utc = dt.datetime.now(dt.timezone.utc)
    token = os.environ.get("GITHUB_TOKEN", "").strip() or None
    cache_ttl = 0 if args.no_cache else args.cache_ttl
    try:
        fixture_data = json.loads(Path(args.fixture).read_text(encoding="utf-8")) if args.fixture else None
        report = _inspect_single_repo(
            repo_arg=args.repo,
            fixture_data=fixture_data,
            timeout=args.timeout,
            token=token,
            cache_ttl=cache_ttl,
            check_release=False,
            now_utc=now_utc,
            preferred_entry=str(args.entry or ""),
            max_closure_files=int(args.max_closure_files),
        )
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[ERROR] 微闭包拆件测绘失败：{exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        output = json.dumps(
            {
                "mode": "extract",
                "generated_at_utc": now_utc.isoformat(),
                "full_name": report["full_name"],
                "head_commit": report["head_commit"],
                "license": report["license"],
                "xray_gate": report["xray_gate"],
                "entry_closure": (report.get("architecture_signals") or {}).get("entry_closure"),
                "entry_candidates": (report.get("architecture_signals") or {}).get("entry_candidates"),
            },
            ensure_ascii=False,
            indent=2,
        ) + "\n"
    else:
        output = render_extract_markdown(report)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return _xray_exit_code(report, strict=bool(getattr(args, "strict", False)))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=f"零依赖免 Token 的 GitHub 开源轮子宽筛、对比与微闭包拆件工具 (v{VERSION})")
    subparsers = parser.add_subparsers(dest="command")

    p_search = subparsers.add_parser("search", help="按英文工程关键词宽筛候选开源轮子")
    p_search.add_argument("-q", "--query", action="append", default=[], help="英文搜索关键词（可重复传多次）")
    p_search.add_argument("--min-stars", type=int, default=50, help="最低 Star 门槛（默认 50）")
    p_search.add_argument("--limit", type=int, default=8, help="最多输出候选数量（默认 8）")
    p_search.add_argument("--per-query", type=int, default=10, help="每组关键词拉取条数（默认 10，最大 30）")
    p_search.add_argument("--sort", choices=["stars", "updated", "best-match"], default="stars", help="GitHub 搜索排序")
    p_search.add_argument("--format", choices=["markdown", "json"], default="markdown", help="输出格式")
    p_search.add_argument("--timeout", type=int, default=15, help="超时秒数")
    p_search.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL_SEC, help="本地缓存有效期秒数（默认 600）")
    p_search.add_argument("--no-cache", action="store_true", help="禁用本地临时缓存")
    p_search.add_argument("--fixture", help="离线测试 JSON 文件")
    p_search.add_argument("--out", help="可选输出文件路径")

    p_inspect = subparsers.add_parser("inspect", help="对指定 owner/repo 进行免 Token 锁版 X 光透视与微闭包初测")
    p_inspect.add_argument("repo", nargs="?", help="目标仓库 owner/repo 或 GitHub URL")
    p_inspect.add_argument("--entry", default="", help="可选：显式指定要分析微闭包的入口文件相对路径")
    p_inspect.add_argument("--max-closure-files", type=int, default=DEFAULT_MAX_CLOSURE_FILES, help="微闭包最大展开文件数（默认 12）")
    p_inspect.add_argument("--format", choices=["markdown", "json"], default="markdown", help="输出格式")
    p_inspect.add_argument("--timeout", type=int, default=15, help="超时秒数")
    p_inspect.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL_SEC, help="本地缓存有效期秒数（默认 600）")
    p_inspect.add_argument("--no-cache", action="store_true", help="禁用本地临时缓存")
    p_inspect.add_argument("--check-release", action="store_true", help="额外消耗 REST 配额核对最新 Release Tag 是否与锁版 Commit SHA 一致")
    p_inspect.add_argument("--strict", action="store_true", help="严格模式：存在未拉取仓内源码时返回退出码 3")
    p_inspect.add_argument("--fixture", help="离线测试 JSON 文件")
    p_inspect.add_argument("--out", help="可选输出文件路径")

    p_compare = subparsers.add_parser("compare", help="横向对比 2~4 个候选 GitHub 仓库的体量、协议、依赖与可拆性")
    p_compare.add_argument("repos", nargs="*", help="2~4 个目标仓库（owner/repo 或 GitHub URL）")
    p_compare.add_argument("--max-closure-files", type=int, default=DEFAULT_MAX_CLOSURE_FILES, help="每个仓微闭包最大展开文件数（默认 12）")
    p_compare.add_argument("--format", choices=["markdown", "json"], default="markdown", help="输出格式")
    p_compare.add_argument("--timeout", type=int, default=15, help="超时秒数")
    p_compare.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL_SEC, help="本地缓存有效期秒数（默认 600）")
    p_compare.add_argument("--no-cache", action="store_true", help="禁用本地临时缓存")
    p_compare.add_argument("--check-release", action="store_true", help="核对最新 Release Tag 一致性")
    p_compare.add_argument("--fixture", help="离线对比测试 JSON 文件（含 2~4 个仓库字典列表）")
    p_compare.add_argument("--out", help="可选输出文件路径")

    p_extract = subparsers.add_parser("extract", help="为指定仓库与入口文件生成最小可剥离微闭包拆件蓝图")
    p_extract.add_argument("repo", nargs="?", help="目标仓库 owner/repo 或 GitHub URL")
    p_extract.add_argument("--entry", default="", help="可选：显式指定入口文件相对路径（省略则自动探测主入口）")
    p_extract.add_argument("--max-closure-files", type=int, default=DEFAULT_MAX_CLOSURE_FILES, help="微闭包最大展开文件数（默认 12，上限 30）")
    p_extract.add_argument("--format", choices=["markdown", "json"], default="markdown", help="输出格式")
    p_extract.add_argument("--timeout", type=int, default=15, help="超时秒数")
    p_extract.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL_SEC, help="本地缓存有效期秒数（默认 600）")
    p_extract.add_argument("--no-cache", action="store_true", help="禁用本地临时缓存")
    p_extract.add_argument("--strict", action="store_true", help="严格模式：存在未拉取仓内源码时返回退出码 3")
    p_extract.add_argument("--fixture", help="离线测试 JSON 文件")
    p_extract.add_argument("--out", help="可选输出文件路径")

    return parser


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    try:
        raw_argv = list(sys.argv[1:] if argv is None else argv)
        if raw_argv and raw_argv[0] not in {"search", "inspect", "compare", "extract", "-h", "--help"}:
            raw_argv = ["search"] + raw_argv

        parser = build_arg_parser()
        args = parser.parse_args(raw_argv)
        if args.command == "inspect":
            return run_inspect(args)
        if args.command == "compare":
            return run_compare(args)
        if args.command == "extract":
            return run_extract(args)
        if args.command == "search":
            return run_search(args)
        parser.print_help()
        return 0
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2
    except Exception as exc:
        # 内部异常统一退出码 2，避免与 ALERT 退出码 1 混淆！
        print(f"[INTERNAL ERROR] repo-xray 运行异常：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
