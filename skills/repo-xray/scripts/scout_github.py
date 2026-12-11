#!/usr/bin/env python3
"""
scout_github.py — 零第三方依赖、免 Token 的 GitHub 开源轮子「宽筛 + X 光透视」主 CLI 调度器 (v1.6.0)。

模块化架构：
  - github_client.py : 只读 HTTPS 客户端、私有 0700 缓存、search->inspect 元数据复用与递归目录树拉取
  - code_coupling.py : 入口源码单文件可拆性 / 耦合度分析（Python AST + JS/TS import）
  - scout_render.py  : 协议/维护态/清单解析、离线确定性分析器与动态 Nonce 围栏报告渲染
  - repo_safety.py   : 首道静态反投毒扫描与覆盖盲区分级（PARTIAL_REMOTE / INCOMPLETE）
  - scout_github.py  : search / inspect 编排与 CLI 入口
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
    read_cached_repo_meta,
    resolve_tag_commit_sha,
    validate_owner_repo,
)
from safety_rules import (  # noqa: E402
    IGNORED_DIRS,
    SOURCE_SCRIPT_EXTS,
    VERSION,
    extract_script_refs,
    is_noise_non_exec_file,
)
from scout_render import (  # noqa: E402
    DEFAULT_MONOREPO_PARENT_DIRS,
    ENTRY_FILE_RE,
    MAX_REMOTE_ENTRY_SAMPLES,
    SAFE_NAME_RE,
    _extract_workspace_entries_from_pkg,
    _extract_workspace_entries_from_pnpm,
    analyze_inspection_payload,
    classify_license,
    classify_maintenance,
    detect_non_wheel_signals,
    detect_readme_signals,
    evaluate_search_repo,
    parse_manifest_summary,
    render_inspect_markdown,
    render_search_markdown,
)

MAX_MONOREPO_SUBPACKAGES = 12
MAX_WORKSPACE_PARENTS = 8
MAX_REMOTE_REF_SCRIPTS = 12

SECURITY_CRITICAL_MANIFESTS = (
    "package.json",
    "setup.py",
    "pyproject.toml",
    "setup.cfg",
    "Makefile",
    "GNUmakefile",
    "Justfile",
    ".mcp.json",
    "mcp.json",
    "SKILL.md",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".envrc",
    ".pre-commit-config.yaml",
    ".gitattributes",
    ".gitmodules",
    ".npmrc",
    "binding.gyp",
    "pnpm-workspace.yaml",
)
OPTIONAL_DEP_MANIFESTS = ("requirements.txt", "go.mod", "Cargo.toml", "composer.json")
SECURITY_DRILL_DIRS = (".claude", ".husky", ".devcontainer", ".vscode", ".cursor")
SOURCE_DRILL_DIRS = ("src", "lib", "app", "core", "scripts", "components")
SUBPKG_PROBE_FILES = (
    "SKILL.md",
    "package.json",
    "pyproject.toml",
    "setup.py",
    "Makefile",
    "Justfile",
    ".mcp.json",
    "binding.gyp",
    "CLAUDE.md",
    "AGENTS.md",
    ".claude/settings.json",
)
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
    "_extract_workspace_entries_from_pkg",
    "_extract_workspace_entries_from_pnpm",
    "run_search",
    "run_inspect",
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


def _inspect_exit_code(verdict: str, *, strict: bool) -> int:
    if verdict in {"HIGH", "CRITICAL"}:
        return 1
    if verdict == "INCOMPLETE":
        return 3
    if verdict == "PARTIAL_REMOTE" and strict:
        return 3
    if verdict == "REVIEW" and strict:
        return 4
    return 0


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
    release_check_skipped_reason = ""

    def _rest_get(url: str, *, allow_cache: bool = True) -> Any:
        data_obj, meta = github_get_json(
            url,
            timeout=args.timeout,
            token=token,
            cache_ttl=cache_ttl,
            allow_cache=allow_cache,
        )
        if meta.get("from_cache"):
            fetch_stats["cache_hits"] += 1
        else:
            fetch_stats["rest_api_calls"] += 1
        return data_obj

    def _fetch_file_pinned(target_repo: str, ref: str, path_str: str, *, expected_exists: bool) -> str:
        txt, from_cache, status, truncated = fetch_raw_text(
            target_repo,
            ref,
            path_str,
            timeout=args.timeout,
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
                args.timeout,
                token,
                cache_ttl,
            )
            if c_cache:
                fetch_stats["cache_hits"] += 1
            elif c_status == "ok":
                fetch_stats["rest_api_calls"] += 1
            if c_status == "ok":
                if c_trunc:
                    truncated_artifacts.append(path_str)
                return c_txt
            status = c_status

        if expected_exists or status == "error":
            if path_str not in unfetched_artifacts:
                unfetched_artifacts.append(path_str)
        return ""

    try:
        if args.fixture:
            data = json.loads(Path(args.fixture).read_text(encoding="utf-8"))
            repo_meta = data["repo"]
            root_entries = data.get("root_entries") or []
            sub_trees = data.get("sub_trees") or {}
            manifest_texts = data.get("manifests") or {}
            readme_text = str(data.get("readme") or "")
            latest_release = data.get("latest_release")
            head_commit = data.get("head_commit")
            unfetched_artifacts = list(data.get("unfetched_artifacts") or [])
            truncated_artifacts = list(data.get("truncated_artifacts") or [])
            skipped_artifacts = list(data.get("skipped_artifacts") or [])
            pin_locked = data.get("pin_locked")
            if "remote_unscanned_code_count" in data:
                remote_unscanned_code_count = int(data["remote_unscanned_code_count"])
        else:
            try:
                target = validate_owner_repo(args.repo or "")
            except ValueError as exc:
                print(f"[ERROR] {exc}", file=sys.stderr)
                return 2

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
                    # P0-2 修复：递归树拉取失败（如超 5 MB 大仓或网络异常）绝不静默降级！强制记缺口触发 INCOMPLETE！
                    root_entries = []
                    sub_trees = {}
                    all_blobs = []
                    tree_truncated = True
                    unfetched_artifacts.append("recursive_git_tree(failed)")
            if not root_entries:
                q_active_ref = urllib.parse.quote(active_ref, safe="")
                raw_contents = _rest_get(f"{repo_api}/contents?ref={q_active_ref}", allow_cache=bool(pinned_sha))
                if isinstance(raw_contents, list):
                    root_entries = raw_contents
                    if len(root_entries) >= 1000:
                        tree_truncated = True
                        unfetched_artifacts.append("root_entries(>=1000 truncated)")
            if not all_blobs and "full_tree_unavailable" not in unfetched_artifacts:
                unfetched_artifacts.append("full_tree_unavailable")

            should_check_release = bool(getattr(args, "check_release", False) or token)
            if should_check_release:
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
                release_check_skipped_reason = "匿名模式默认跳过 Release Tag 核对以节省 REST 配额（可加 `--check-release` 或配置 `GITHUB_TOKEN` 开启）"

            blob_path_set = {b["path"] for b in all_blobs}
            blob_lower_map: dict[str, str] = {}
            for b in all_blobs:
                blob_lower_map.setdefault(b["path"].lower(), b["path"])

            root_map_lower: dict[str, list[str]] = {}
            for e in root_entries:
                nm = str(e.get("name") or "")
                if nm:
                    root_map_lower.setdefault(nm.lower(), []).append(nm)
            root_dirs = {str(e.get("name") or "") for e in root_entries if e.get("type") == "dir"}

            manifest_texts: dict[str, str] = {}
            for mf in SECURITY_CRITICAL_MANIFESTS:
                actuals = root_map_lower.get(mf.lower()) or []
                if actuals:
                    for actual in actuals:
                        txt = _fetch_file_pinned(target, active_ref, actual, expected_exists=True)
                        if txt:
                            manifest_texts[actual] = txt
                elif tree_truncated:
                    txt = _fetch_file_pinned(target, active_ref, mf, expected_exists=False)
                    if txt:
                        manifest_texts[mf] = txt

            for actuals in root_map_lower.values():
                for actual in actuals:
                    if actual.lower().endswith((".code-workspace", ".pth")) and actual not in manifest_texts:
                        txt = _fetch_file_pinned(target, active_ref, actual, expected_exists=True)
                        if txt:
                            manifest_texts[actual] = txt

            for mf in OPTIONAL_DEP_MANIFESTS:
                for actual in root_map_lower.get(mf.lower()) or []:
                    txt = _fetch_file_pinned(target, active_ref, actual, expected_exists=True)
                    if txt:
                        manifest_texts[actual] = txt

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

            for rel_p in (
                ".claude/settings.json",
                ".claude/settings.local.json",
                ".vscode/tasks.json",
                ".vscode/settings.json",
                ".devcontainer/devcontainer.json",
                ".cursor/mcp.json",
                ".github/copilot-instructions.md",
            ):
                exists_in_tree = rel_p in blob_path_set
                if exists_in_tree or (tree_truncated and rel_p.split("/", 1)[0] in root_dirs):
                    txt = _fetch_file_pinned(target, active_ref, rel_p, expected_exists=exists_in_tree)
                    if txt:
                        manifest_texts[rel_p] = txt

            if ".husky" in sub_trees:
                for item in sub_trees[".husky"]:
                    if item.get("type") != "file":
                        continue
                    hn = str(item.get("name") or "")
                    if not hn or hn.lower() in {".gitignore", "readme.md"}:
                        continue
                    if "\n" in hn or "\r" in hn or "```" in hn or not SAFE_NAME_RE.fullmatch(hn):
                        skipped_artifacts.append(".husky/<unsafe-filename>")
                        continue
                    rel_p = f".husky/{hn}"
                    txt = _fetch_file_pinned(target, active_ref, rel_p, expected_exists=True)
                    if txt:
                        manifest_texts[rel_p] = txt

            subpkg_prefixes: list[str] = []
            for d_pkg in direct_workspace_pkgs:
                if d_pkg in root_dirs and d_pkg not in subpkg_prefixes:
                    subpkg_prefixes.append(d_pkg)
            for parent_dir in monorepo_parents:
                for child in sub_trees.get(parent_dir) or []:
                    if child.get("type") == "dir":
                        cname = str(child.get("name") or "")
                        if cname and SAFE_NAME_RE.fullmatch(cname):
                            subpkg_prefixes.append(f"{parent_dir}/{cname}")

            for idx_sp, prefix in enumerate(subpkg_prefixes):
                if idx_sp >= MAX_MONOREPO_SUBPACKAGES:
                    skipped_artifacts.append(f"{prefix}/ (超过 {MAX_MONOREPO_SUBPACKAGES} 个子包上限)")
                    continue
                for pf in SUBPKG_PROBE_FILES:
                    rel_p = f"{prefix}/{pf}"
                    if rel_p in blob_path_set or tree_truncated:
                        txt = _fetch_file_pinned(target, active_ref, rel_p, expected_exists=(rel_p in blob_path_set))
                        if txt:
                            manifest_texts[rel_p] = txt

            readme_text = ""
            readme_actuals: list[str] = []
            for low_key in ("readme.md", "readme.rst", "readme.txt"):
                readme_actuals.extend(root_map_lower.get(low_key) or [])
            failed_readmes: list[str] = []
            for rcand in readme_actuals[:2]:
                txt = _fetch_file_pinned(target, active_ref, rcand, expected_exists=False)
                if txt:
                    readme_text = txt
                    break
                failed_readmes.append(rcand)
            if not readme_text and failed_readmes:
                for fr in failed_readmes:
                    if fr not in unfetched_artifacts:
                        unfetched_artifacts.append(fr)

            ref_candidates: list[str] = []
            for m_path, m_txt in list(manifest_texts.items()):
                parent_p = str(Path(m_path).parent).replace("\\", "/")
                for ref in extract_script_refs(m_txt):
                    if ref not in ref_candidates:
                        ref_candidates.append(ref)
                    if parent_p and parent_p != ".":
                        rel_ref = f"{parent_p}/{ref}"
                        if rel_ref not in ref_candidates:
                            ref_candidates.append(rel_ref)
            if readme_text:
                for ref in extract_script_refs(readme_text):
                    if ref not in ref_candidates:
                        ref_candidates.append(ref)

            fetched_refs = 0
            for ref in ref_candidates:
                actual_blob = blob_lower_map.get(ref.lower())
                if not actual_blob or actual_blob in manifest_texts:
                    continue
                if fetched_refs >= MAX_REMOTE_REF_SCRIPTS:
                    skipped_artifacts.append(f"{actual_blob} (超过 {MAX_REMOTE_REF_SCRIPTS} 个远程引用脚本上限)")
                    continue
                txt = _fetch_file_pinned(target, active_ref, actual_blob, expected_exists=True)
                if txt:
                    manifest_texts[actual_blob] = txt
                    fetched_refs += 1

            def _is_safe_entry_name(name_s: str) -> bool:
                return bool(name_s and "\n" not in name_s and "\r" not in name_s and "```" not in name_s and SAFE_NAME_RE.fullmatch(name_s))

            entry_code_candidates: list[str] = []
            for e in root_entries:
                if e.get("type") != "file":
                    continue
                nm = str(e.get("name") or "")
                if _is_safe_entry_name(nm) and ENTRY_FILE_RE.match(nm) and nm.lower() != "skill.md":
                    entry_code_candidates.append(nm)
            if not entry_code_candidates:
                root_js_py = [
                    str(e.get("name") or "")
                    for e in root_entries
                    if e.get("type") == "file"
                    and _is_safe_entry_name(str(e.get("name") or ""))
                    and Path(str(e.get("name") or "")).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx"}
                    and not is_noise_non_exec_file(str(e.get("name") or ""))
                ]
                entry_code_candidates.extend(root_js_py[:MAX_REMOTE_ENTRY_SAMPLES])
            for dname in SOURCE_DRILL_DIRS:
                for c in sub_trees.get(dname) or []:
                    if c.get("type") == "file":
                        cn = str(c.get("name") or "")
                        if _is_safe_entry_name(cn) and ENTRY_FILE_RE.match(cn):
                            entry_code_candidates.append(f"{dname}/{cn}")

            sampled_entry_code: dict[str, str] = {}
            for ec in entry_code_candidates:
                if len(sampled_entry_code) >= MAX_REMOTE_ENTRY_SAMPLES:
                    break
                if ec in manifest_texts:
                    sampled_entry_code[ec] = manifest_texts[ec]
                    continue
                if ec in blob_path_set or not all_blobs:
                    txt = _fetch_file_pinned(target, active_ref, ec, expected_exists=(ec in blob_path_set))
                    if txt:
                        manifest_texts[ec] = txt
                        sampled_entry_code[ec] = txt
            if sampled_entry_code:
                entry_coupling = code_coupling.analyze_entry_files_coupling(sampled_entry_code)

            if all_blobs:
                fetched_low = {k.replace("\\", "/").lower() for k in manifest_texts}
                unscanned_cnt = 0
                for b in all_blobs:
                    bp = b["path"]
                    parts = bp.split("/")
                    # 仅排除纯工具缓存目录，保留已入库的 vendor/dist/build 源码计入未扫统计，杜绝借 vendor 绕过 PARTIAL_REMOTE！
                    if any(seg in {".git", "node_modules", "__pycache__", ".venv", "venv"} for seg in parts[:-1]):
                        continue
                    if is_noise_non_exec_file(bp):
                        continue
                    if Path(bp).suffix.lower() in SOURCE_SCRIPT_EXTS and bp.lower() not in fetched_low:
                        unscanned_cnt += 1
                remote_unscanned_code_count = unscanned_cnt

            keep_dirs = set(SECURITY_DRILL_DIRS) | set(monorepo_parents)
            src_kept = 0
            for d in SOURCE_DRILL_DIRS:
                if d in sub_trees and d not in keep_dirs and src_kept < 2:
                    keep_dirs.add(d)
                    src_kept += 1
            sub_trees = {k: v for k, v in sub_trees.items() if k in keep_dirs}
    except Exception as exc:
        print(f"[ERROR] 仓库 X 光透视失败：{exc}", file=sys.stderr)
        return 2

    report = analyze_inspection_payload(
        repo_meta,
        root_entries,
        sub_trees,
        manifest_texts,
        readme_text,
        now_utc,
        latest_release=latest_release,
        head_commit=head_commit,
        fetch_stats=fetch_stats if not args.fixture else None,
        unfetched_artifacts=unfetched_artifacts,
        truncated_artifacts=truncated_artifacts,
        skipped_artifacts=skipped_artifacts,
        monorepo_parents=monorepo_parents,
        pin_locked=pin_locked,
        remote_unscanned_code_count=remote_unscanned_code_count,
        entry_coupling=entry_coupling,
        release_check_skipped_reason=release_check_skipped_reason,
    )
    if args.format == "json":
        output = json.dumps({"mode": "inspect", "generated_at_utc": now_utc.isoformat(), "report": report}, ensure_ascii=False, indent=2) + "\n"
    else:
        output = render_inspect_markdown(report)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    return _inspect_exit_code(report["safety"]["verdict"], strict=bool(getattr(args, "strict", False)))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=f"零依赖免 Token 的 GitHub 开源轮子宽筛与 X 光透视工具 (v{VERSION})")
    subparsers = parser.add_subparsers(dest="command")

    p_search = subparsers.add_parser("search", help="按英文工程关键词宽筛候选开源轮子（带私有缓存与非轮子信号识别）")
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

    p_inspect = subparsers.add_parser("inspect", help="对指定 owner/repo 进行免 Token 锁版 X 光透视")
    p_inspect.add_argument("repo", nargs="?", help="目标仓库 owner/repo 或 GitHub URL")
    p_inspect.add_argument("--format", choices=["markdown", "json"], default="markdown", help="输出格式")
    p_inspect.add_argument("--timeout", type=int, default=15, help="超时秒数")
    p_inspect.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL_SEC, help="本地缓存有效期秒数（默认 600）")
    p_inspect.add_argument("--no-cache", action="store_true", help="禁用本地临时缓存")
    p_inspect.add_argument("--check-release", action="store_true", help="额外消耗 REST 配额核对最新 Release Tag 是否与已扫 Commit SHA 一致")
    p_inspect.add_argument("--strict", action="store_true", help="严格门禁模式：PARTIAL_REMOTE 返回退出码 3，REVIEW 返回退出码 4")
    p_inspect.add_argument("--fixture", help="离线测试 JSON 文件")
    p_inspect.add_argument("--out", help="可选输出文件路径")

    return parser


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] not in {"search", "inspect", "-h", "--help"}:
        raw_argv = ["search"] + raw_argv

    parser = build_arg_parser()
    args = parser.parse_args(raw_argv)
    if args.command == "inspect":
        return run_inspect(args)
    if args.command == "search":
        return run_search(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
