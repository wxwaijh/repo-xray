#!/usr/bin/env python3
"""
code_coupling.py — repo-xray v1.6.0 入口源码单文件可拆性 / 耦合度分析器（纯标准库）。

用 Python 内置 `ast` 与轻量 JS/TS import 解析，在 0 额外 REST 配额下判断候选入口文件的：
  - 代码行数
  - 内部相对导入数（internal_relative_imports）
  - 外部第三方包导入数（external_imports）
  - 标准库/内置模块导入数（stdlib_imports）
  - 一句话「单文件可拆性」结论（🟢 单文件零耦合可直拆 / 🟢 低耦合易拆件 / 🟡 中度耦合 / 🔴 高度耦合）
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Any

_PY_STDLIB: frozenset[str] = getattr(sys, "stdlib_module_names", frozenset()) | frozenset(
    {"__future__", "builtins", "sys", "os", "re", "json", "math", "time", "pathlib", "typing"}
)

_NODE_BUILTINS = frozenset(
    {
        "assert",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "crypto",
        "dgram",
        "dns",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "querystring",
        "readline",
        "stream",
        "string_decoder",
        "timers",
        "tls",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "worker_threads",
        "zlib",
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


def _strip_js_comments(code: str) -> str:
    s = _JS_BLOCK_COMMENT_RE.sub("", code)
    return _JS_LINE_COMMENT_RE.sub(r"\1", s)


def _pkg_root_js(spec: str) -> str:
    if spec.startswith("@"):
        parts = spec.split("/")
        return "/".join(parts[:2])
    return spec.split("/", 1)[0]


def _classify_extractability(
    line_count: int,
    internal_count: int,
    external_count: int,
    *,
    has_dynamic_import: bool = False,
) -> tuple[str, str]:
    if has_dynamic_import:
        return (
            "MODERATE",
            f"🟡 含动态导入/执行（{line_count} 行，静态导入内部 {internal_count} 项 / 外部 {external_count} 项，轻量解析仅供参考，须人工复核）",
        )
    if internal_count == 0 and external_count == 0:
        len_note = "，单文件较长可按需裁剪" if line_count > 1500 else ""
        return "STANDALONE", f"🟢 单文件零耦合可直拆（{line_count} 行，零内部相对导入、零外部第三方包{len_note}；轻量静态解析）"
    if internal_count == 0 and external_count <= 2:
        return "EASY", f"🟢 低耦合易拆件（{line_count} 行，零内部相对导入，仅 {external_count} 项外部包；轻量静态解析）"
    if internal_count <= 3 and external_count <= 5:
        return "MODERATE", f"🟡 中度耦合（{line_count} 行，内部相对导入 {internal_count} 项、外部包 {external_count} 项，需连带子模块抽取）"
    return "TIGHT", f"🔴 高度耦合（{line_count} 行，内部导入 {internal_count} 项、外部包 {external_count} 项，建议整包评估或仅扒骨架）"


def analyze_source_coupling(rel_path: str, code_text: str) -> dict[str, Any]:
    """分析单个入口源码文件的依赖耦合度与拆件友好度。"""
    suffix = Path(rel_path).suffix.lower()
    line_count = len(code_text.splitlines())
    internal_imports: list[str] = []
    external_imports: list[str] = []
    stdlib_imports: list[str] = []
    parse_note = ""
    has_dynamic_import = False

    if suffix == ".py":
        try:
            tree = ast.parse(code_text, filename=rel_path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top == "importlib":
                            has_dynamic_import = True
                        if top in _PY_STDLIB:
                            if top not in stdlib_imports:
                                stdlib_imports.append(top)
                        elif top not in external_imports:
                            external_imports.append(top)
                elif isinstance(node, ast.ImportFrom):
                    if node.level and node.level > 0:
                        mod_ref = "." * node.level + (node.module or "")
                        if mod_ref not in internal_imports:
                            internal_imports.append(mod_ref)
                    elif node.module:
                        top = node.module.split(".", 1)[0]
                        if top == "importlib":
                            has_dynamic_import = True
                        if top in _PY_STDLIB:
                            if top not in stdlib_imports:
                                stdlib_imports.append(top)
                        elif top not in external_imports:
                            external_imports.append(top)
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in {"__import__", "exec", "eval"}:
                        has_dynamic_import = True
                    elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                        has_dynamic_import = True
        except SyntaxError:
            parse_note = "Python AST 解析失败（可能含语法兼容差异），耦合指标仅供参考"
    elif suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        cleaned = _strip_js_comments(code_text)
        if re.search(r"\bimport\s*\(|\beval\s*\(|\bnew\s+Function\s*\(", cleaned):
            has_dynamic_import = True
        for m in _JS_IMPORT_RE.finditer(cleaned):
            spec = (m.group(1) or m.group(2) or m.group(3) or "").strip()
            if not spec:
                continue
            if spec.startswith((".", "/")):
                if spec not in internal_imports:
                    internal_imports.append(spec)
            elif spec.startswith("node:") or spec.split("/", 1)[0] in _NODE_BUILTINS:
                clean_b = spec[5:] if spec.startswith("node:") else spec.split("/", 1)[0]
                if clean_b not in stdlib_imports:
                    stdlib_imports.append(clean_b)
            else:
                root = _pkg_root_js(spec)
                if root not in external_imports:
                    external_imports.append(root)
    else:
        parse_note = f"暂未针对 {suffix or '无后缀'} 启用导入解析"

    level, label = _classify_extractability(
        line_count,
        len(internal_imports),
        len(external_imports),
        has_dynamic_import=has_dynamic_import,
    )
    return {
        "file": rel_path,
        "line_count": line_count,
        "internal_relative_imports": internal_imports[:20],
        "external_imports": external_imports[:20],
        "stdlib_imports": stdlib_imports[:20],
        "has_dynamic_import": has_dynamic_import,
        "extractability_level": level,
        "extractability_label": label,
        "parse_note": parse_note,
    }


def analyze_entry_files_coupling(entry_code_map: dict[str, str]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for rel_path, code_text in entry_code_map.items():
        if not code_text:
            continue
        if Path(rel_path).suffix.lower() in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
            results.append(analyze_source_coupling(rel_path, code_text))
    return results
