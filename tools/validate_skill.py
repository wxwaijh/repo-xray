#!/usr/bin/env python3
"""
validate_skill.py — WorkBuddy 开放平台 & 通用 Agent Skill 上架合规自检门禁（支持单技能或全仓扫描）。
"""

from __future__ import annotations

import argparse
import re
import sys
import zipfile
from pathlib import Path

REQUIRED_FRONTMATTER_FIELDS = (
    "name",
    "display_name",
    "display_name_en",
    "description",
    "description_zh",
    "description_en",
    "version",
    "author",
    "license",
)

SECRET_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
BACKTICK_PY_RE = re.compile(r"`[^`\n]*?\b([A-Za-z0-9_-]+\.py)\b[^`\n]*?`")
EXTERNAL_ECOSYSTEM_PY_NAMES = {"setup.py", "manage.py", "conftest.py"}


def parse_frontmatter(md_text: str) -> tuple[dict[str, str], str]:
    lines = md_text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md 缺少起始 YAML Frontmatter 分隔符 `---`")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError("SKILL.md 缺少结束 YAML Frontmatter 分隔符 `---`")

    fm: dict[str, str] = {}
    current_key: str | None = None
    in_block = False
    for line in lines[1:end_idx]:
        if not line.strip():
            continue
        if line.lstrip().startswith("#") and not in_block:
            continue
        if not line[0].isspace() and ":" in line:
            key, val = line.split(":", 1)
            key = key.strip()
            cleaned = val.strip()
            if cleaned in {"|", ">", "|-", ">-"}:
                fm[key] = ""
                in_block = True
            else:
                is_quoted = (
                    (len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"')
                    or (len(cleaned) >= 2 and cleaned[0] == "'" and cleaned[-1] == "'")
                )
                if not is_quoted and ": " in cleaned:
                    raise ValueError(
                        f"YAML 语法风险：字段 `{key}` 的未加引号值中包含 `: `（会被严格 YAML 解析器拒收），请为该值包裹双引号。"
                    )
                fm[key] = cleaned[1:-1] if is_quoted else cleaned
                in_block = False
            current_key = key
        elif current_key is not None:
            stripped = line.strip()
            if stripped.startswith("- ") and not in_block:
                raw_item = stripped[2:].strip()
                is_q = (
                    (len(raw_item) >= 2 and raw_item[0] == '"' and raw_item[-1] == '"')
                    or (len(raw_item) >= 2 and raw_item[0] == "'" and raw_item[-1] == "'")
                )
                if not is_q and ": " in raw_item:
                    raise ValueError(
                        f"YAML 语法风险：列表 `{current_key}` 存在含 `: ` 的未加引号项，请包裹双引号。"
                    )
                item = raw_item[1:-1] if is_q else raw_item
            else:
                item = stripped
            prev = fm.get(current_key, "")
            fm[current_key] = (prev + "\n" + item).strip() if prev else item

    return fm, "\n".join(lines[end_idx + 1 :])


def validate_skill_dir(skill_dir: Path) -> list[str]:
    errors: list[str] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        return [f"缺少核心文件：{skill_md}"]

    text = skill_md.read_text(encoding="utf-8")
    try:
        fm, body = parse_frontmatter(text)
    except ValueError as exc:
        return [str(exc)]

    for field in REQUIRED_FRONTMATTER_FIELDS:
        if not fm.get(field):
            errors.append(f"[{skill_dir.name}] Frontmatter 缺少必填字段：`{field}`")

    name = fm.get("name", "")
    if name and not NAME_RE.fullmatch(name):
        errors.append(f"[{skill_dir.name}] `name` 格式不合法：{name}")
    if name and skill_dir.name != name:
        errors.append(f"[{skill_dir.name}] `name` ({name}) 与目录名 ({skill_dir.name}) 不一致")

    version = fm.get("version", "")
    if version and not SEMVER_RE.fullmatch(version):
        errors.append(f"[{skill_dir.name}] `version` 不符合语义化版本规范：{version}")

    for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", body):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        rel = target.split("#", 1)[0]
        if rel and not (skill_dir / rel).exists():
            errors.append(f"[{skill_dir.name}] SKILL.md 引用了不存在的相对路径：{rel}")

    bundled_py_names = {p.name for p in skill_dir.rglob("*.py") if "__pycache__" not in p.parts}

    for file_path in skill_dir.rglob("*"):
        if not file_path.is_file():
            continue
        if "__pycache__" in file_path.parts or file_path.suffix == ".pyc":
            continue
        if file_path.suffix == ".md":
            md_text = file_path.read_text(encoding="utf-8", errors="replace")
            for m in BACKTICK_PY_RE.finditer(md_text):
                py_name = m.group(1)
                if py_name not in bundled_py_names and py_name not in EXTERNAL_ECOSYSTEM_PY_NAMES:
                    errors.append(
                        f"[{skill_dir.name}] 文档 {file_path.relative_to(skill_dir)} 引用了包内不存在的脚本 `{py_name}`（会被开放平台判为内置文件缺失）"
                    )
        if file_path.suffix in {".md", ".py", ".txt", ".json", ".yml", ".yaml", ".sh", ".js"}:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            for pat in SECRET_PATTERNS:
                if pat.search(content):
                    errors.append(f"[{skill_dir.name}] 检测到疑似硬编码密钥：{file_path.relative_to(skill_dir)}")
        if file_path.suffix == ".py":
            try:
                compile(file_path.read_text(encoding="utf-8"), str(file_path), "exec")
            except SyntaxError as exc:
                errors.append(f"[{skill_dir.name}] Python 语法错误 {file_path.name}: {exc}")

    return errors


def validate_zip(zip_path: Path) -> list[str]:
    errors: list[str] = []
    if not zip_path.is_file():
        return [f"找不到 ZIP 文件：{zip_path}"]
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        if "SKILL.md" not in names:
            errors.append(f"[{zip_path.name}] ZIP 根目录未直接包含 SKILL.md（不能多包一层外层目录）")
        for member in names:
            if member.startswith("/") or ".." in Path(member).parts:
                errors.append(f"[{zip_path.name}] ZIP 包含不安全路径：{member}")
            if "__pycache__" in member or member.endswith(".pyc") or member.endswith(".DS_Store"):
                errors.append(f"[{zip_path.name}] ZIP 混入缓存/系统垃圾文件：{member}")
    return errors


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = argparse.ArgumentParser(description="WorkBuddy 双技能合规与打包校验脚本")
    parser.add_argument("target", help="单个 Skill 目录，或包含多个子技能的 skills/ 目录")
    parser.add_argument("--zip", dest="zip_path", help="可选：同步校验对应的 WorkBuddy .zip 包")
    args = parser.parse_args(argv)

    target = Path(args.target)
    skill_dirs = [target] if (target / "SKILL.md").is_file() else sorted(p for p in target.iterdir() if p.is_dir() and (p / "SKILL.md").is_file())
    if not skill_dirs:
        print(f"[FAIL] 未在 {target} 中找到包含 SKILL.md 的技能目录。", file=sys.stderr)
        return 1

    errors: list[str] = []
    for sd in skill_dirs:
        errors.extend(validate_skill_dir(sd))
    if args.zip_path:
        errors.extend(validate_zip(Path(args.zip_path)))

    if errors:
        print(f"[FAIL] 共发现 {len(errors)} 项合规问题：")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(f"[PASS] {len(skill_dirs)} 个 Skill 目录合规校验全部通过：{', '.join(d.name for d in skill_dirs)}")
    if args.zip_path:
        print(f"[PASS] WorkBuddy ZIP 包结构校验通过：{args.zip_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
