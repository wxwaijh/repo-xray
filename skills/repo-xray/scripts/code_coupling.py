#!/usr/bin/env python3
"""
code_coupling.py — repo-xray v2.0.0 全仓模块感知与最小可剥离微闭包分析器（纯标准库）。

核心能力升级（v2.0）：
  1. 诚实处理语法解析失败：遇到 Python `SyntaxError` 严格返回 `UNKNOWN`（绝不再误标“单文件可直拆”）；
  2. 全仓模块与路径别名交叉解析：
     - Python：结合全仓递归文件树识别仓内顶层包与同级模块（`from mypkg.utils import ...` / `import sibling`
       精准归类为内部仓内依赖，不再误判成第三方包或漏算耦合！）；
     - JS/TS：解析 `tsconfig.json` / `jsconfig.json` 的 `compilerOptions.paths` / `baseUrl` 以及
       `package.json` 的 `#imports`（Subpath Imports），精准识别 `@/utils`、`~/core`、`#internal/x` 等路径别名；
  3. 最小可剥离微闭包（`trace_minimal_closure`）：沿着入口的内部仓内依赖做 BFS 追踪（上限 12 文件，
     走 `raw.githubusercontent.com/{sha}` 零 REST 配额），直接给出：
     「搬走该核心功能只需抄哪 N 个文件、总计多少行、需要连带哪几个外部包」，作为启发式拆件参考。
"""

from __future__ import annotations

import ast
import json
import posixpath
import re
import sys
from collections import deque
from pathlib import Path
from typing import Any, Callable

from xray_guard import clean_rel_prefix, loads_jsonc

_PY_STDLIB: frozenset[str] = getattr(sys, "stdlib_module_names", frozenset()) | frozenset(
    {"__future__", "builtins", "sys", "os", "re", "json", "math", "time", "pathlib", "typing"}
)

_NODE_BUILTINS = frozenset(
    {
        "assert", "buffer", "child_process", "cluster", "console", "crypto", "dgram", "dns",
        "events", "fs", "http", "http2", "https", "module", "net", "os", "path", "perf_hooks",
        "process", "querystring", "readline", "stream", "string_decoder", "timers", "tls", "tty",
        "url", "util", "v8", "vm", "worker_threads", "zlib",
    }
)

_JS_IMPORT_RE = re.compile(
    r"""(?mx)
    (?:^|[;\s])(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]([^'"\r\n]+)['"]
    | \brequire\s*\(\s*['"]([^'"\r\n]+)['"]\s*\)
    | \bimport\s*\(\s*['"]([^'"\r\n]+)['"]\s*\)
    """
)
_JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_JS_LINE_COMMENT_RE = re.compile(r"(^|[ \t])//[^\r\n]*", re.M)
_JS_EXTS = (".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx")


def _strip_js_comments(code: str) -> str:
    s = _JS_BLOCK_COMMENT_RE.sub("", code)
    return _JS_LINE_COMMENT_RE.sub(r"\1", s)


def _pkg_root_js(spec: str) -> str:
    if spec.startswith("@"):
        parts = spec.split("/")
        return "/".join(parts[:2])
    return spec.split("/", 1)[0]


def _parse_tsconfig_aliases(tsconfig_text: str) -> tuple[str, list[tuple[str, list[str]]]]:
    if not tsconfig_text.strip():
        return "", []
    cfg = loads_jsonc(tsconfig_text)
    if not isinstance(cfg, dict):
        return "", []
    co = cfg.get("compilerOptions")
    if not isinstance(co, dict):
        return "", []
    base_url = clean_rel_prefix(str(co.get("baseUrl") or "")).rstrip("/")
    paths = co.get("paths")
    aliases: list[tuple[str, list[str]]] = []
    if isinstance(paths, dict):
        for pat, targets in paths.items():
            if isinstance(pat, str) and isinstance(targets, list):
                tlist = [clean_rel_prefix(str(t)) for t in targets if isinstance(t, str) and t.strip()]
                if tlist:
                    aliases.append((pat.strip(), tlist))
    return base_url, aliases


def _collect_conditional_targets(node: Any, out: list[str]) -> None:
    """递归提取 package.json imports/exports 的运行时目标（跳过纯类型声明 types 分支）。"""
    if isinstance(node, str) and node.strip():
        c = clean_rel_prefix(node)
        if not c.endswith(".d.ts") and c not in out:
            out.append(c)
    elif isinstance(node, dict):
        preferred = ("import", "default", "node", "require", "browser", "module")
        seen_k: set[str] = set()
        for k in preferred:
            if k in node:
                seen_k.add(k)
                _collect_conditional_targets(node[k], out)
        for k, v in node.items():
            if k in seen_k or k == "types":
                continue
            _collect_conditional_targets(v, out)


def _parse_package_subpath_imports(pkg_text: str) -> list[tuple[str, list[str]]]:
    if not pkg_text.strip():
        return []
    try:
        pkg = json.loads(pkg_text.lstrip("\ufeff"))
    except Exception:
        return []
    if not isinstance(pkg, dict) or not isinstance(pkg.get("imports"), dict):
        return []
    aliases: list[tuple[str, list[str]]] = []
    for pat, target in pkg["imports"].items():
        if not isinstance(pat, str) or not pat.startswith("#"):
            continue
        tlist: list[str] = []
        _collect_conditional_targets(target, tlist)
        if tlist:
            aliases.append((pat.strip(), tlist))
    return aliases


def build_repo_module_index(
    all_blob_paths: list[str],
    *,
    tsconfig_text: str = "",
    package_json_text: str = "",
) -> dict[str, Any]:
    """根据全仓递归目录树 + tsconfig.json paths + package.json #imports 建立仓内模块解析索引。"""
    blob_set: set[str] = set()
    blob_lower_map: dict[str, str] = {}
    py_modules: dict[str, str] = {}
    py_top_pkgs: set[str] = set()

    for raw_p in all_blob_paths:
        p = clean_rel_prefix(raw_p)
        if not p:
            continue
        blob_set.add(p)
        blob_lower_map.setdefault(p.lower(), p)
        if p.endswith(".py"):
            # 同时支持根布局 `pkg/mod.py` 与 src 布局 `src/pkg/mod.py`
            candidates = [p]
            if p.startswith("src/") and len(p) > 4:
                candidates.append(p[4:])
            for cand in candidates:
                no_ext = cand[:-3]
                if no_ext.endswith("/__init__"):
                    mod = no_ext[:-9].replace("/", ".")
                    if mod:
                        py_modules.setdefault(mod, p)
                        # 仅含 __init__.py 的目录或根目录单文件模块登记为仓内顶层包，防止 docs/examples 误遮挡第三方包
                        py_top_pkgs.add(mod.split(".", 1)[0])
                elif no_ext == "__init__":
                    mod = ""
                else:
                    mod = no_ext.replace("/", ".")
                    if mod:
                        py_modules.setdefault(mod, p)
                        if "." not in mod:
                            py_top_pkgs.add(mod)

    base_url, ts_aliases = _parse_tsconfig_aliases(tsconfig_text)
    pkg_aliases = _parse_package_subpath_imports(package_json_text)
    return {
        "blob_set": blob_set,
        "blob_lower_map": blob_lower_map,
        "py_modules": py_modules,
        "py_top_pkgs": py_top_pkgs,
        "js_base_url": base_url,
        "js_aliases": ts_aliases + pkg_aliases,
    }


def _match_blob_js(candidate_no_norm: str, repo_index: dict[str, Any]) -> str | None:
    norm = posixpath.normpath(clean_rel_prefix(candidate_no_norm))
    if norm.startswith("..") or norm == ".":
        return None
    bset: set[str] = repo_index["blob_set"]
    blow: dict[str, str] = repo_index["blob_lower_map"]

    # 支持 TS 中写 `.js` 指向 `.ts`（ESM TypeScript 惯例）
    probes = [norm]
    if norm.endswith((".js", ".mjs", ".cjs")):
        stem = norm.rsplit(".", 1)[0]
        probes.extend([f"{stem}.ts", f"{stem}.tsx", f"{stem}.jsx"])
    for ext in _JS_EXTS:
        probes.append(f"{norm}{ext}")
    for ext in _JS_EXTS:
        probes.append(f"{norm}/index{ext}")

    for pr in probes:
        if pr in bset:
            return pr
        hit = blow.get(pr.lower())
        if hit:
            return hit
    return None


def _resolve_js_internal(importer_path: str, spec: str, repo_index: dict[str, Any]) -> tuple[bool, str | None]:
    """返回 (is_internal, resolved_blob_path)。支持相对路径、tsconfig paths 与 package.json #imports。"""
    if not spec:
        return False, None
    if spec.startswith((".", "/")):
        base_dir = posixpath.dirname(clean_rel_prefix(importer_path))
        joined = spec.lstrip("/") if spec.startswith("/") else posixpath.join(base_dir, spec)
        return True, _match_blob_js(joined, repo_index)

    # 匹配路径别名（@/utils、~/core、#internal/* 等）
    base_url = str(repo_index.get("js_base_url") or "")
    for pat, targets in repo_index.get("js_aliases") or []:
        if "*" in pat:
            prefix, suffix = pat.split("*", 1)
            if spec.startswith(prefix) and spec.endswith(suffix):
                mid = spec[len(prefix) : len(spec) - len(suffix) if suffix else len(spec)]
                for tgt in targets:
                    expanded = tgt.replace("*", mid)
                    if base_url and not expanded.startswith(base_url + "/"):
                        hit = _match_blob_js(posixpath.join(base_url, expanded), repo_index)
                        if hit:
                            return True, hit
                    hit = _match_blob_js(expanded, repo_index)
                    if hit:
                        return True, hit
                return True, None
        elif spec == pat:
            for tgt in targets:
                hit = _match_blob_js(posixpath.join(base_url, tgt) if base_url else tgt, repo_index) or _match_blob_js(tgt, repo_index)
                if hit:
                    return True, hit
            return True, None

    # 常见未配置 tsconfig 仍沿用的前端内部别名特征（@/、~/、#）
    if spec.startswith(("@/", "~/", "#")):
        stripped = spec[2:] if spec.startswith(("@/", "~/")) else spec[1:]
        for root_prefix in ("src", "lib", "app", ""):
            cand = posixpath.join(root_prefix, stripped) if root_prefix else stripped
            hit = _match_blob_js(cand, repo_index)
            if hit:
                return True, hit
        return True, None

    if base_url:
        hit = _match_blob_js(posixpath.join(base_url, spec), repo_index)
        if hit:
            return True, hit
    return False, None


def _append_parent_inits(resolved: list[str], target_path: str, bset: set[str]) -> None:
    """Python 运行时导入包内子模块会先执行各级父包 __init__.py，将其补齐进微闭包。"""
    parts = clean_rel_prefix(target_path).split("/")
    for depth in range(1, len(parts)):
        init_cand = "/".join(parts[:depth]) + "/__init__.py"
        if init_cand in bset and init_cand not in resolved and init_cand != target_path:
            resolved.append(init_cand)


def _resolve_py_internal(
    importer_path: str,
    mod_name: str,
    level: int,
    imported_names: list[str],
    repo_index: dict[str, Any],
) -> tuple[bool, list[str]]:
    """返回 (is_internal, resolved_blob_paths)。结合全仓模块表准确识别相对导入、同仓绝对导入与父包 __init__.py！"""
    py_mods: dict[str, str] = repo_index.get("py_modules") or {}
    py_top: set[str] = repo_index.get("py_top_pkgs") or set()
    bset: set[str] = repo_index.get("blob_set") or set()
    resolved: list[str] = []

    importer_clean = clean_rel_prefix(importer_path)
    imp_dir = posixpath.dirname(importer_clean)

    def _add_hit(path_str: str) -> None:
        if path_str in bset and path_str not in resolved:
            resolved.append(path_str)
            _append_parent_inits(resolved, path_str, bset)

    if level > 0:
        cur = imp_dir
        for _ in range(level - 1):
            cur = posixpath.dirname(cur)
        sub_parts = mod_name.split(".") if mod_name else []
        base_rel = posixpath.join(cur, *sub_parts) if sub_parts else cur
        probes = []
        if base_rel and base_rel != ".":
            probes.extend([f"{base_rel}.py", f"{base_rel}/__init__.py"])
        for nm in imported_names:
            sub = posixpath.join(base_rel, nm) if base_rel and base_rel != "." else nm
            probes.extend([f"{sub}.py", f"{sub}/__init__.py"])
        for pr in probes:
            _add_hit(posixpath.normpath(pr))
        return True, resolved

    if not mod_name:
        return False, []

    top = mod_name.split(".", 1)[0]
    # 仅在非标准 Python 包目录（无 __init__.py 的独立脚本目录如 scripts/）允许同级隐式模块解析，防止包内 mypkg/redis.py 吞掉 PyPI redis
    imp_is_pkg = bool(imp_dir and f"{imp_dir}/__init__.py" in bset)
    if imp_dir and not imp_is_pkg:
        sib_probes = [
            posixpath.join(imp_dir, *mod_name.split(".")) + ".py",
            posixpath.join(imp_dir, *mod_name.split("."), "__init__.py"),
        ]
        for sp in sib_probes:
            _add_hit(posixpath.normpath(sp))
        if resolved:
            return True, resolved

    if mod_name in py_mods:
        _add_hit(py_mods[mod_name])
        for nm in imported_names:
            sub_mod = f"{mod_name}.{nm}"
            if sub_mod in py_mods:
                _add_hit(py_mods[sub_mod])
        return True, resolved
    if top in py_top:
        if top in py_mods:
            _add_hit(py_mods[top])
        for nm in imported_names:
            sub_mod = f"{mod_name}.{nm}"
            if sub_mod in py_mods:
                _add_hit(py_mods[sub_mod])
        return True, resolved
    return False, []


def _classify_extractability(
    line_count: int,
    internal_count: int,
    external_count: int,
    *,
    has_dynamic_import: bool = False,
    parse_failed: bool = False,
) -> tuple[str, str]:
    if parse_failed:
        return (
            "UNKNOWN",
            f"⚪ 语法解析失败（{line_count} 行，可能含高版本语法或非标准写法），无法判定耦合度，须人工核查源码",
        )
    if has_dynamic_import:
        return (
            "MODERATE",
            f"🟡 含动态导入/执行（{line_count} 行，静态内部 {internal_count} 项 / 外部 {external_count} 项；启发式静态解析仅供参考）",
        )
    if internal_count == 0 and external_count == 0:
        len_note = "，单文件较长可按需裁剪" if line_count > 1500 else ""
        return "STANDALONE", f"🟢 单文件独立候选（{line_count} 行，0 内部依赖、0 外部包{len_note}；启发式静态解析）"
    if internal_count == 0 and external_count <= 2:
        return "EASY", f"🟢 低耦合候选（{line_count} 行，0 内部依赖，仅 {external_count} 项外部包；启发式静态解析）"
    if internal_count <= 3 and external_count <= 5:
        return "MODERATE", f"🟡 中度耦合（{line_count} 行，内部依赖 {internal_count} 项、外部包 {external_count} 项，建议按微闭包打包抽取）"
    return "TIGHT", f"🔴 高度耦合（{line_count} 行，内部依赖 {internal_count} 项、外部包 {external_count} 项，建议整包评估或仅扒骨架）"


def analyze_source_coupling(
    rel_path: str,
    code_text: str,
    *,
    repo_index: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """分析单个入口源码文件的依赖耦合度（支持全仓模块表 + tsconfig/package 别名 + SyntaxError 诚实报 UNKNOWN）。"""
    idx = repo_index or build_repo_module_index([])
    suffix = Path(rel_path).suffix.lower()
    line_count = len(code_text.splitlines())
    internal_imports: list[str] = []
    resolved_internal_files: list[str] = []
    unresolved_internal_imports: list[str] = []
    external_imports: list[str] = []
    stdlib_imports: list[str] = []
    parse_note = ""
    parse_failed = False
    has_dynamic_import = False

    def _add_unique(lst: list[str], val: str) -> None:
        if val and val not in lst:
            lst.append(val)

    if suffix == ".py":
        has_nul = "\x00" in code_text
        parse_src = code_text.replace("\x00", "") if has_nul else code_text
        if has_nul:
            parse_failed = True
            parse_note = "Python 源码含 NUL 字节，耦合度标为 UNKNOWN，须交 repo-shield 审查"
        try:
            tree = ast.parse(parse_src, filename=rel_path)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            parse_failed = True
            parse_note = "Python AST 解析失败（含语法错误、NUL 字节或极端深层嵌套），耦合度标为 UNKNOWN"
        else:
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top == "importlib":
                            has_dynamic_import = True
                        is_root_shadow = (f"{top}.py" in idx["blob_set"] or f"{top}/__init__.py" in idx["blob_set"]) and "/" not in clean_rel_prefix(rel_path)
                        if top in _PY_STDLIB and not is_root_shadow:
                            _add_unique(stdlib_imports, top)
                            continue
                        is_int, targets = _resolve_py_internal(rel_path, alias.name, 0, [], idx)
                        if is_int:
                            _add_unique(internal_imports, alias.name)
                            if targets:
                                for t in targets:
                                    _add_unique(resolved_internal_files, t)
                            else:
                                _add_unique(unresolved_internal_imports, alias.name)
                        else:
                            _add_unique(external_imports, top)
                elif isinstance(node, ast.ImportFrom):
                    names = [a.name for a in node.names if a.name != "*"]
                    mod = node.module or ""
                    if node.level and node.level > 0:
                        ref_label = "." * node.level + mod
                        _add_unique(internal_imports, ref_label)
                        _, targets = _resolve_py_internal(rel_path, mod, node.level, names, idx)
                        if targets:
                            for t in targets:
                                _add_unique(resolved_internal_files, t)
                        else:
                            _add_unique(unresolved_internal_imports, ref_label)
                    elif mod:
                        top = mod.split(".", 1)[0]
                        if top == "importlib":
                            has_dynamic_import = True
                        is_root_shadow = (f"{top}.py" in idx["blob_set"] or f"{top}/__init__.py" in idx["blob_set"]) and "/" not in clean_rel_prefix(rel_path)
                        if top in _PY_STDLIB and not is_root_shadow:
                            _add_unique(stdlib_imports, top)
                            continue
                        is_int, targets = _resolve_py_internal(rel_path, mod, 0, names, idx)
                        if is_int:
                            _add_unique(internal_imports, mod)
                            if targets:
                                for t in targets:
                                    _add_unique(resolved_internal_files, t)
                            else:
                                _add_unique(unresolved_internal_imports, mod)
                        else:
                            _add_unique(external_imports, top)
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in {"__import__", "exec", "eval"}:
                        has_dynamic_import = True
                    elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                        has_dynamic_import = True
    elif suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        cleaned = _strip_js_comments(code_text)
        if re.search(r"\bimport\s*\(|\beval\s*\(|\bnew\s+Function\s*\(", cleaned):
            has_dynamic_import = True
        for m in _JS_IMPORT_RE.finditer(cleaned):
            spec = (m.group(1) or m.group(2) or m.group(3) or "").strip()
            if not spec:
                continue
            if spec.startswith("node:") or spec.split("/", 1)[0] in _NODE_BUILTINS:
                clean_b = spec[5:] if spec.startswith("node:") else spec.split("/", 1)[0]
                _add_unique(stdlib_imports, clean_b)
                continue
            is_int, target = _resolve_js_internal(rel_path, spec, idx)
            if is_int:
                _add_unique(internal_imports, spec)
                if target:
                    _add_unique(resolved_internal_files, target)
                else:
                    _add_unique(unresolved_internal_imports, spec)
            else:
                _add_unique(external_imports, _pkg_root_js(spec))
    else:
        parse_failed = True
        parse_note = f"暂未针对 {suffix or '无后缀'} 启用导入解析"

    level, label = _classify_extractability(
        line_count,
        len(internal_imports),
        len(external_imports),
        has_dynamic_import=has_dynamic_import,
        parse_failed=parse_failed,
    )
    return {
        "file": rel_path,
        "line_count": line_count,
        "internal_relative_imports": internal_imports,
        "resolved_internal_files": resolved_internal_files,
        "unresolved_internal_imports": unresolved_internal_imports,
        "external_imports": external_imports,
        "stdlib_imports": stdlib_imports,
        "has_dynamic_import": has_dynamic_import,
        "parse_failed": parse_failed,
        "extractability_level": level,
        "extractability_label": label,
        "parse_note": parse_note,
    }


def trace_minimal_closure(
    entry_path: str,
    fetch_fn: Callable[[str], str | None],
    repo_index: dict[str, Any],
    *,
    initial_code_map: dict[str, str] | None = None,
    max_files: int = 12,
) -> dict[str, Any]:
    """
    从指定入口文件出发 BFS 追踪全仓最小可剥离文件闭环（0 额外 REST，仅按需拉取 raw 文件）。
    契约：fetch_fn 返回 `str` 表示成功（合法 0 字节空文件如空 __init__.py 返回 `""`），仅失败返回 `None`！
    """
    entry_norm = clean_rel_prefix(entry_path)
    code_cache: dict[str, str] = {
        clean_rel_prefix(k): v for k, v in (initial_code_map or {}).items() if v is not None
    }
    queue: deque[str] = deque([entry_norm])
    visited: set[str] = set()
    closure_files: list[dict[str, Any]] = []
    external_deps: list[str] = []
    unresolved_internal: list[str] = []
    unfetched_internal: list[str] = []
    has_dynamic_import = False
    any_parse_failed = False
    truncated = False

    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        if len(visited) >= max_files:
            truncated = True
            break
        visited.add(cur)

        code: str | None = code_cache.get(cur)
        if code is None:
            code = fetch_fn(cur)
            if code is not None:
                code_cache[cur] = code
        if code is None:
            unfetched_internal.append(cur)
            continue

        try:
            info = analyze_source_coupling(cur, code, repo_index=repo_index)
        except Exception:
            any_parse_failed = True
            closure_files.append({"path": cur, "lines": len(code.splitlines()), "internal_deps": [], "external_deps": []})
            continue
        closure_files.append(
            {
                "path": cur,
                "lines": info["line_count"],
                "internal_deps": info["resolved_internal_files"],
                "external_deps": info["external_imports"],
            }
        )
        if info["parse_failed"]:
            any_parse_failed = True
        if info["has_dynamic_import"]:
            has_dynamic_import = True
        for dep in info["external_imports"]:
            if dep not in external_deps:
                external_deps.append(dep)
        for unres in info["unresolved_internal_imports"]:
            if unres not in unresolved_internal:
                unresolved_internal.append(unres)
        for nxt in info["resolved_internal_files"]:
            if nxt not in visited and nxt not in queue:
                if len(visited) + len(queue) >= max_files:
                    truncated = True
                else:
                    queue.append(nxt)

    total_files = len(closure_files)
    total_lines = sum(f["lines"] for f in closure_files)

    if any_parse_failed or total_files == 0 or unfetched_internal:
        status = "UNKNOWN"
        level = "UNKNOWN"
        label = f"⚪ 微闭包不完整（已解析 {total_files} 文件，存在语法解析或文件拉取失败，请克隆本地核查）"
    elif truncated:
        status = "TRUNCATED"
        level = "TIGHT"
        label = f"🔴 内部依赖链超 {max_files} 文件上限（已展 {total_files} 文件 / {total_lines} 行，外部包 {len(external_deps)} 项，属高耦合整包型，建议整包评估或只扒骨架）"
    elif has_dynamic_import or unresolved_internal:
        status = "PARTIAL"
        level = "MODERATE"
        label = (
            f"🟡 启发式微闭包 {total_files} 文件 / {total_lines} 行（外部包 {len(external_deps)} 项，"
            f"含动态导入或 {len(unresolved_internal)} 处未解析内部引用，拆件前须人工补核）"
        )
    elif total_files == 1 and len(external_deps) == 0:
        status = "COMPLETE"
        level = "STANDALONE"
        label = f"🟢 单文件独立候选（1 文件 / {total_lines} 行，0 内部依赖、0 外部包；启发式静态解析）"
    elif total_files <= 4 and len(external_deps) <= 3 and total_lines <= 1800:
        status = "COMPLETE"
        level = "MICRO_CLOSURE"
        label = f"🟢 微闭包可打包拆走（共 {total_files} 文件 / {total_lines} 行，外部包 {len(external_deps)} 项；启发式静态解析）"
    elif total_files <= 8 and len(external_deps) <= 6:
        status = "COMPLETE"
        level = "MODERATE"
        label = f"🟡 中型可拆模块组（共 {total_files} 文件 / {total_lines} 行，外部包 {len(external_deps)} 项；启发式静态解析）"
    else:
        status = "COMPLETE"
        level = "TIGHT"
        label = f"🔴 重耦合模块组（共 {total_files} 文件 / {total_lines} 行，外部包 {len(external_deps)} 项，建议整包评估或仅扒架构骨架）"

    return {
        "entry": entry_norm,
        "status": status,
        "heuristic_level": level,
        "heuristic_label": label,
        "total_files": total_files,
        "total_lines": total_lines,
        "closure_files": closure_files,
        "external_deps": external_deps,
        "unresolved_internal": unresolved_internal,
        "unfetched_internal": unfetched_internal,
        "has_dynamic_import": has_dynamic_import,
        "truncated": truncated,
    }


def analyze_entry_files_coupling(
    entry_code_map: dict[str, str],
    *,
    repo_index: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for rel_path, code_text in entry_code_map.items():
        if code_text is None:
            continue
        if Path(rel_path).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
            results.append(analyze_source_coupling(rel_path, code_text, repo_index=repo_index))
    return results
