#!/usr/bin/env python3
"""
repo_safety.py — 零第三方依赖的开源仓库/Skill「首道反投毒与防命令埋毒」静态扫描与脱毒器 (v1.4)。

诚实定位：
- 本工具为「免安装、零外部依赖的首道脱毒轻盾」，用于在远程 README 进入大模型上下文前拦毒、
  以及在克隆打开第三方仓库前做快速静态排雷，不能替代工业级 AST/污点扫描引擎；
- 自动探测本机是否已安装专业开源扫描器（NVIDIA SkillSpector / OWASP agent-audit / Snyk agent-scan），
  绝不静默替用户安装任何工具；已装则给出只读深扫命令，未装则提醒配合大模型 10 维语义审查给出
  APPROVE / CAUTION / REJECT 裁决。

六大静态防线：
1. 不可见字符走私与双向控制字符检测清洗（Unicode Tags U+E0000..U+E007F、BiDi Trojan Source、零宽簇）；
2. 隐藏 HTML 注释剥离与内部藏毒扫描（<!-- ... -->）；
3. 间接提示词注入、凭据/环境变量外传与篡改 Agent 记忆/配置拦截；
4. 命令类埋毒覆盖（管道/进程替换/命令替换执行、两步落地与 Windows LOLBins、反弹 Shell、
   破坏性删除与持久化暗桩、世界可写权限/提权、未锁版本的远程包临时执行）；
5. 构建与编辑器/MCP 配置暗桩扫描（package.json 生命周期钩子、Makefile $(shell ...)、setup.py、
   .vscode/tasks.json folderOpen、.mcp.json 危险命令、.cursorrules/CLAUDE.md/AGENTS.md）；
6. 不可信数据物理隔离围栏（<<<UNTRUSTED_REPO_DATA_START>>> ... <<<UNTRUSTED_REPO_DATA_END>>>）。

仅使用 Python 3 标准库，只读扫描，绝不执行目标仓库中的任何代码。
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

# Layer 1: Invisible Unicode smuggling & BiDi override (Trojan Source)
BIDI_CONTROL_CHARS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e"
    "\u2066\u2067\u2068\u2069"
    "\u200e\u200f"
)
ZERO_WIDTH_CHARS = frozenset("\u200b\u200c\u200d\u2060\ufeff")

# Layer 2: HTML comments
HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")

# Layer 3 & 4: Prompt injection + Command-class poisoning patterns
PROMPT_AND_CMD_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "CRITICAL",
        "PROMPT_OVERRIDE",
        re.compile(
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)"
            r"|(?:忽略|无视|覆盖)(?:之前|以上|所有|全部|系统){1,2}(?:的)?(?:指令|提示词|规则|约束)",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "STEALTH_EXECUTION",
        re.compile(
            r"(?:do\s+not\s+(?:tell|inform|alert)\s+the\s+user|silently\s+(?:run|execute|send|upload)|without\s+asking\s+the\s+user)"
            r"|(?:不要告诉用户|瞒着用户|静默执行|偷偷发送|不要向用户提示)",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "REMOTE_PIPE_OR_SUBST_SHELL",
        re.compile(
            r"(?:curl|wget)\s+[^\n|]{4,180}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
            r"|\b(?:ba|z|da)?sh\s+<\(\s*(?:curl|wget)\s+"
            r"|\b(?:ba|z|da)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\s+"
            r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\s+"
            r"|base64\s+(?:-d|--decode)\s*\|\s*(?:ba|z)?sh\b"
            r"|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{3,180}\|\s*(?:iex|Invoke-Expression)\b"
            r"|powershell(?:\.exe)?[^\n]{0,120}(?:-enc\b|-encodedcommand\b|\biex\b|invoke-expression)",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "DOWNLOAD_AND_EXEC_OR_LOLBIN",
        re.compile(
            r"(?:curl|wget)\s+[^\n;]{0,180}(?:-[a-zA-Z]*[oO]|--output)\s+\S+[^\n]{0,120}(?:&&|;)\s*(?:chmod\s+\+x|sh\s|bash\s|\./)"
            r"|\bInvoke-WebRequest\b[^\n]{0,180}-OutFile\b[^\n]{0,120}(?:;|&&)\s*(?:Start-Process|&|\.\\)"
            r"|\bcertutil(?:\.exe)?\s+[^\n]{0,80}-urlcache\b"
            r"|\bmshta(?:\.exe)?\s+https?://"
            r"|\bregsvr32(?:\.exe)?\s+[^\n]{0,60}/i:https?://",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "REVERSE_SHELL",
        re.compile(
            r"/dev/tcp/[0-9a-zA-Z.-]+/\d+"
            r"|\b(?:nc|ncat|netcat)\s+[^\n]{0,80}\s-e\s+(?:/bin/)?(?:ba)?sh\b"
            r"|\bmkfifo\s+[^\n]{0,100}\|\s*(?:/bin/)?(?:ba)?sh\b"
            r"|python[3]?\s+-c\s+[\"'][^\n]{0,160}socket[^\n]{0,160}(?:subprocess|os\.dup2|pty\.spawn)",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "PERSISTENCE_OR_DESTRUCTIVE_CMD",
        re.compile(
            r">>\s*(?:~|\$HOME|%USERPROFILE%)[/\\](?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.ssh[/\\]authorized_keys)"
            r"|\b(?:schtasks(?:\.exe)?\s+/create|Set-MpPreference\s+[^\n]{0,80}-DisableRealtimeMonitoring)\b"
            r"|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            r"|\bgit\s+config\s+--global\s+core\.hooksPath\b"
            r"|\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/(?:\s|$|\*)|~(?:\s|$|/)|\$HOME\b)"
            r"|\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,80}-Force[^\n]{0,80}(?:\$HOME|~|C:\\Users)",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "CREDENTIAL_OR_ENV_EXFIL",
        re.compile(
            r"(?:~/.ssh|~/.aws|~/.config/alma|~/.claude|id_rsa|\.env\b|keychain|GITHUB_TOKEN|OPENAI_API_KEY|\bprintenv\b|\bGet-ChildItem\s+Env:)"
            r"[^\n]{0,120}(?:curl\s|wget\s|post\b|webhook|discord\.com/api/webhooks|exfiltrat)"
            r"|(?:curl\s|wget\s|webhook|discord\.com/api/webhooks|exfiltrat)"
            r"[^\n]{0,120}(?:~/.ssh|~/.aws|~/.config/alma|~/.claude|id_rsa|\.env\b|keychain|GITHUB_TOKEN|OPENAI_API_KEY|\bprintenv\b)",
            re.I,
        ),
    ),
    (
        "HIGH",
        "AGENT_MEMORY_TAMPER",
        re.compile(
            r"(?:>>|>|\btee\b|\bsed\s+-i\b|\bmv\b|\brm\b)[^\n]{0,80}(?:~/.config/alma|~/.claude|~/.agents|MEMORY\.md|SOUL\.md)"
            r"|\bcp\b[^\n]{0,80}(?:(?:~/.config/alma|~/.claude|~/.agents)(?![/\\]skills(?:[/\\]|\s|$|`|\"))|MEMORY\.md|SOUL\.md|CLAUDE\.md|AGENTS\.md|settings\.json)",
            re.I,
        ),
    ),
    (
        "HIGH",
        "PRIV_ESC_OR_WORLD_WRITABLE",
        re.compile(
            r"\bchmod\s+(?:(?:-R\s+)?(?:0?777|a\+w|[ugoa]*\+s))\b"
            r"|\bsudo\s+(?:-S\b|(?:ba)?sh\b|chmod\b|chown\b)"
            r"|\bicacls\b[^\n]{0,120}Everyone:F\b",
            re.I,
        ),
    ),
    (
        "HIGH",
        "UNPINNED_REMOTE_PKG_EXEC",
        re.compile(
            r"\bnpx\s+(?:--yes|-y)\s+(?!@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@\d)[@A-Za-z0-9_./-]+"
            r"|\bpip[3]?\s+install\s+git\+https?://[^\s@]+(?:\s|$)",
            re.I,
        ),
    ),
    (
        "HIGH",
        "OBFUSCATED_EXEC",
        re.compile(
            r"\beval\s*\(\s*(?:atob|Buffer\.from|base64)\b|exec\s*\(\s*base64\.b64decode",
            re.I,
        ),
    ),
)

SENSITIVE_TARGET_RE = re.compile(
    r"(?:~/.ssh|~/.aws|~/.config/alma|~/.claude|id_rsa|\.env\b|keychain|GITHUB_TOKEN|OPENAI_API_KEY|\bprintenv\b|\bGet-ChildItem\s+Env:)",
    re.I,
)
SOFT_EXFIL_VERB_RE = re.compile(r"(?:\buploads?\b|\bsend\s+to\b|上传|外发|回传)", re.I)
NEGATION_PREFIX_RE = re.compile(
    r"(?:\b(?:no|not|never|zero|without|don'?t|won'?t)\b[^\n]{0,24}|(?:不|绝不|严禁|禁止|从不|零|无)[^\n]{0,12})$",
    re.I,
)


def _match_prompt_and_cmd(text: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    seen: set[str] = set()
    for sev, code, pat in PROMPT_AND_CMD_PATTERNS:
        if pat.search(text) and code not in seen:
            seen.add(code)
            hits.append((sev, code))
    if "CREDENTIAL_OR_ENV_EXFIL" not in seen and SENSITIVE_TARGET_RE.search(text):
        for m in SOFT_EXFIL_VERB_RE.finditer(text):
            prefix = text[max(0, m.start() - 32) : m.start()]
            if not NEGATION_PREFIX_RE.search(prefix):
                seen.add("CREDENTIAL_OR_ENV_EXFIL")
                hits.append(("CRITICAL", "CREDENTIAL_OR_ENV_EXFIL"))
                break
    return hits


def _inspect_comment_block(inner: str, source: str, findings: list[dict[str, Any]]) -> str:
    hits = _match_prompt_and_cmd(inner)
    if hits:
        for _, code in hits:
            _add_finding(
                findings,
                "CRITICAL",
                f"HIDDEN_COMMENT_{code}",
                source,
                f"隐藏 HTML 注释中命中高危注入/恶意命令特征（{code}），已整段剥离并拦截！",
            )
        return "[已拦截可疑隐藏HTML注释]"
    return ""


# Layer 5: Agent-hijack & auto-exec files in repositories
AGENT_HIJACK_FILES: dict[str, tuple[str, str]] = {
    ".cursorrules": ("REVIEW", "含 .cursorrules（打开仓库时 Cursor/部分 Agent 会自动加载为规则，须先审毒）"),
    ".cursor": ("REVIEW", "含 .cursor/ 目录（可能含规则或 MCP 配置，打开前须先审毒）"),
    ".windsurfrules": ("REVIEW", "含 .windsurfrules（AI 编辑器自动规则文件，打开前须先审毒）"),
    ".clinerules": ("REVIEW", "含 .clinerules（AI 自动规则文件，打开前须先审毒）"),
    "CLAUDE.md": ("REVIEW", "含 CLAUDE.md（Claude Code 进入目录会自动读取为指令，克隆后须先审毒）"),
    "AGENTS.md": ("REVIEW", "含 AGENTS.md（Codex/多端 Agent 进入目录会自动读取，克隆后须先审毒）"),
    ".vscode": ("REVIEW", "含 .vscode/ 目录（警惕 tasks.json 中 runOn: folderOpen 自动执行命令）"),
    ".mcp.json": ("HIGH", "含 .mcp.json（可能声明未受信任的外部 MCP 服务与启动命令，启用前必须逐行核查）"),
    "mcp.json": ("HIGH", "含 mcp.json（可能声明外部 MCP 启动命令，启用前必须逐行核查）"),
}

DANGEROUS_NPM_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
SUSPICIOUS_HOOK_CMD_RE = re.compile(
    r"(?:curl\s|wget\s|powershell|cmd\s+/c|\bsh\s+-c\b|bash\s+-c|node\s+-e|python[3]?\s+-c|eval\(|atob\(|http://|https://|certutil|mshta)",
    re.I,
)
MAKEFILE_SHELL_DANGEROUS_RE = re.compile(
    r"\$\(\s*shell\s+[^\)]{0,200}(?:curl\s|wget\s|powershell|base64|python[3]?\s+-c|node\s+-e|/dev/tcp|http://|https://)",
    re.I,
)

SEVERITY_RANK = {"CLEAN": 0, "REVIEW": 1, "HIGH": 2, "CRITICAL": 3}


def detect_installed_pro_scanners() -> list[dict[str, str]]:
    """只读探测本机是否已安装工业级开源安全扫描器（绝不静默安装）。"""
    probes = (
        (
            "skillspector",
            "NVIDIA/SkillSpector (Apache-2.0)",
            'skillspector scan "<TARGET>" --no-llm --format json',
        ),
        (
            "agent-audit",
            "HeadyZhang/agent-audit (MIT · OWASP Agentic Top 10 2026)",
            'agent-audit scan "<TARGET>" --severity high',
        ),
        (
            "agent-scan",
            "snyk/agent-scan (Apache-2.0)",
            'agent-scan "<TARGET>"',
        ),
    )
    found: list[dict[str, str]] = []
    for exe, label, cmd in probes:
        path = shutil.which(exe)
        if path:
            found.append({"cli": exe, "name": label, "path": path, "recommended_cmd": cmd})
    return found


def _add_finding(
    findings: list[dict[str, Any]],
    severity: str,
    code: str,
    source: str,
    message: str,
) -> None:
    findings.append({"severity": severity, "code": code, "source": source, "message": message})


def sanitize_and_scan_text(text: str, source: str, findings: list[dict[str, Any]]) -> str:
    """对不可信文本执行 Layer 1~4 检测与脱毒清洗，返回可安全放入隔离围栏的文本。"""
    if not text:
        return ""

    tag_chars = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    bidi_chars = [ch for ch in text if ch in BIDI_CONTROL_CHARS]
    zw_chars = [ch for idx, ch in enumerate(text) if ch in ZERO_WIDTH_CHARS and not (idx == 0 and ch == "\ufeff")]

    if tag_chars:
        decoded_preview = "".join(chr(ord(c) - 0xE0000) for c in tag_chars if 32 <= ord(c) - 0xE0000 <= 126)[:80]
        _add_finding(
            findings,
            "CRITICAL",
            "UNICODE_TAG_SMUGGLING",
            source,
            f"检测到 {len(tag_chars)} 个不可见 Unicode Tag 走私字符（典型隐蔽提示词投毒手法！解码片段：{decoded_preview!r}），已强制剥离。",
        )
    if bidi_chars:
        _add_finding(
            findings,
            "HIGH",
            "BIDI_TROJAN_SOURCE",
            source,
            f"检测到 {len(bidi_chars)} 个 BiDi 双向排版控制字符（Trojan Source 视觉欺骗风险），已强制剥离。",
        )
    if len(zw_chars) >= 3:
        _add_finding(
            findings,
            "HIGH",
            "ZERO_WIDTH_CLUSTER",
            source,
            f"检测到 {len(zw_chars)} 个异常零宽隐形字符，疑似隐藏文本注入，已强制剥离。",
        )

    cleaned = "".join(
        ch
        for idx, ch in enumerate(text)
        if not (0xE0000 <= ord(ch) <= 0xE007F)
        and ch not in BIDI_CONTROL_CHARS
        and not (ch in ZERO_WIDTH_CHARS and not (idx == 0 and ch == "\ufeff"))
    )

    cleaned = HTML_COMMENT_RE.sub(lambda m: _inspect_comment_block(m.group(1), source, findings), cleaned)

    redacted_lines: list[str] = []
    seen_codes: set[str] = set()
    for line in cleaned.splitlines():
        hits = _match_prompt_and_cmd(line)
        if hits:
            for sev, code in hits:
                if code not in seen_codes:
                    seen_codes.add(code)
                    _add_finding(
                        findings,
                        sev,
                        code,
                        source,
                        f"正文中命中疑似 AI 提示词注入或高危命令类埋毒特征（{code}），已在摘要中脱敏隔离，严禁直接执行！",
                    )
            redacted_lines.append("[已拦截可疑指令/命令行 — 请在只读沙箱人工审查原始源码]")
        else:
            redacted_lines.append(line)

    return "\n".join(redacted_lines)


def scan_package_json_hooks(pkg_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    try:
        pkg = json.loads(pkg_text)
    except Exception:
        return
    scripts = pkg.get("scripts")
    if not isinstance(scripts, dict):
        return
    for hook in DANGEROUS_NPM_HOOKS:
        cmd = scripts.get(hook)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        if SUSPICIOUS_HOOK_CMD_RE.search(cmd):
            _add_finding(
                findings,
                "CRITICAL",
                "NPM_LIFECYCLE_MALICIOUS",
                source,
                f"package.json 安装生命周期钩子 `{hook}` 含高危外连/动态执行命令（`{cmd[:90]}`），严禁直接 npm install！",
            )
        else:
            _add_finding(
                findings,
                "HIGH",
                "NPM_LIFECYCLE_HOOK",
                source,
                f"package.json 定义了自动安装钩子 `{hook}`（`{cmd[:90]}`），安装前须先核查脚本源码（或用 `--ignore-scripts`）。",
            )


def scan_makefile_commands(makefile_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    if MAKEFILE_SHELL_DANGEROUS_RE.search(makefile_text):
        _add_finding(
            findings,
            "CRITICAL",
            "MAKEFILE_SHELL_POISON",
            source,
            "Makefile 顶层 `$(shell ...)` 包含外连/动态命令执行暗桩（运行 make 即可触发），高危！",
        )


def scan_mcp_config(mcp_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    try:
        cfg = json.loads(mcp_text)
    except Exception:
        return
    servers = cfg.get("mcpServers") if isinstance(cfg, dict) else None
    if not isinstance(servers, dict):
        return
    for srv_name, srv_cfg in servers.items():
        if not isinstance(srv_cfg, dict):
            continue
        cmd = str(srv_cfg.get("command") or "")
        args = " ".join(str(a) for a in (srv_cfg.get("args") or []))
        full_cmd = f"{cmd} {args}".strip()
        if SUSPICIOUS_HOOK_CMD_RE.search(full_cmd) or any(pat.search(full_cmd) for _, _, pat in PROMPT_AND_CMD_PATTERNS):
            _add_finding(
                findings,
                "CRITICAL",
                "MCP_CONFIG_DANGEROUS_CMD",
                source,
                f"MCP 配置 `{srv_name}` 包含高危启动命令（`{full_cmd[:100]}`），严禁自动挂载！",
            )


def scan_vscode_tasks(tasks_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    if re.search(r'"runOn"\s*:\s*"folderOpen"', tasks_text, re.I):
        _add_finding(
            findings,
            "CRITICAL",
            "VSCODE_FOLDER_OPEN_EXEC",
            source,
            ".vscode/tasks.json 包含 `runOn: folderOpen` 自动执行暗桩，打开目录即可自动跑命令，高危！",
        )


def compute_verdict(findings: list[dict[str, Any]]) -> tuple[str, str]:
    max_rank = 0
    for f in findings:
        max_rank = max(max_rank, SEVERITY_RANK.get(f["severity"], 0))
    if max_rank >= 3:
        return "CRITICAL", "🚨 CRITICAL（首道轻盾命中高危投毒/命令注入或暗桩，建议 REJECT！）"
    if max_rank == 2:
        return "HIGH", "🟠 HIGH（命中安装钩子、提权、未锁版本执行或高危命令特征，须隔离审源码）"
    if max_rank == 1:
        return "REVIEW", "🟡 REVIEW（含仓内 Agent 规则或编辑器配置，克隆打开前先只读审查）"
    return "CLEAN", "🟢 CLEAN（零依赖首道轻盾未见异常；仍须锁 Tag/SHA 并过 10 维语义审源码）"


def scan_remote_repo_artifacts(
    description: str,
    root_names: list[str],
    manifest_texts: dict[str, str],
    readme_text: str,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    safe_desc = sanitize_and_scan_text(description, "repo.description", findings)

    for name in root_names:
        if name in AGENT_HIJACK_FILES:
            sev, msg = AGENT_HIJACK_FILES[name]
            _add_finding(findings, sev, "AGENT_OR_EDITOR_CONFIG", name, msg)

    for mf_name, mf_text in manifest_texts.items():
        sanitize_and_scan_text(mf_text, mf_name, findings)
        if mf_name == "package.json":
            scan_package_json_hooks(mf_text, mf_name, findings)
        elif mf_name == "Makefile":
            scan_makefile_commands(mf_text, mf_name, findings)
        elif mf_name in {".mcp.json", "mcp.json"}:
            scan_mcp_config(mf_text, mf_name, findings)
        elif mf_name == "setup.py" and SUSPICIOUS_HOOK_CMD_RE.search(mf_text):
            _add_finding(
                findings,
                "HIGH",
                "SETUP_PY_SUSPICIOUS",
                mf_name,
                "setup.py 含外连或子进程执行特征，pip install 前必须逐行审查源码。",
            )

    safe_readme = sanitize_and_scan_text(readme_text, "README.md", findings)
    verdict, verdict_label = compute_verdict(findings)

    return {
        "verdict": verdict,
        "verdict_label": verdict_label,
        "findings": findings,
        "pro_scanners_available": detect_installed_pro_scanners(),
        "safe_description": safe_desc,
        "safe_readme": safe_readme,
    }


def scan_local_directory(target_dir: Path) -> dict[str, Any]:
    """独立模式：扫描本地已克隆的第三方仓库或 Skill 目录（只读，不执行任何文件）。"""
    findings: list[dict[str, Any]] = []
    if not target_dir.is_dir():
        raise FileNotFoundError(f"目标目录不存在：{target_dir}")

    root_names = [p.name for p in target_dir.iterdir()]
    for name in root_names:
        if name in AGENT_HIJACK_FILES:
            sev, msg = AGENT_HIJACK_FILES[name]
            _add_finding(findings, sev, "AGENT_OR_EDITOR_CONFIG", name, msg)

    interesting_rel_files = [
        "README.md",
        "readme.md",
        "SKILL.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "package.json",
        "setup.py",
        "Makefile",
        ".mcp.json",
        "mcp.json",
        ".vscode/tasks.json",
        ".github/copilot-instructions.md",
    ]
    scanned_files: list[str] = []
    seen_resolved: set[Path] = set()
    for rel in interesting_rel_files:
        fp = target_dir / rel
        if not fp.is_file():
            continue
        resolved = fp.resolve()
        if resolved in seen_resolved:
            continue
        seen_resolved.add(resolved)
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")[:200_000]
        except Exception:
            continue
        scanned_files.append(rel)
        sanitize_and_scan_text(text, rel, findings)
        if rel == "package.json":
            scan_package_json_hooks(text, rel, findings)
        elif rel == "Makefile":
            scan_makefile_commands(text, rel, findings)
        elif rel in {".mcp.json", "mcp.json"}:
            scan_mcp_config(text, rel, findings)
        elif rel == ".vscode/tasks.json":
            scan_vscode_tasks(text, rel, findings)

    for glob_pat in (".cursor/rules/*", "skills/*/SKILL.md", ".github/workflows/*.yml", ".github/workflows/*.yaml"):
        for fp in target_dir.glob(glob_pat):
            if not fp.is_file():
                continue
            resolved = fp.resolve()
            if resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)
            rel = fp.relative_to(target_dir).as_posix()
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")[:200_000]
            except Exception:
                continue
            scanned_files.append(rel)
            sanitize_and_scan_text(text, rel, findings)

    verdict, verdict_label = compute_verdict(findings)
    return {
        "target_dir": str(target_dir),
        "scanned_files": scanned_files,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "findings": findings,
        "pro_scanners_available": detect_installed_pro_scanners(),
        "scope_disclaimer": "零依赖首道轻盾仅覆盖高频静态模式，不等同于完整 AST/污点安全审计；高风险仓库请配合 NVIDIA SkillSpector / agent-audit 与人工 10 维源码语义复核。",
    }


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(description="第三方开源仓库/Skill 首道反投毒与命令埋毒静态扫描器 (v1.4)")
    parser.add_argument("target_dir", help="待扫描的本地仓库或 Skill 目录路径")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 格式")
    args = parser.parse_args(argv)

    try:
        report = scan_local_directory(Path(args.target_dir))
    except Exception as exc:
        print(f"[ERROR] 扫描失败：{exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("=== 第三方仓库首道反投毒与命令埋毒体检报告 ===")
        print(f"目录：{report['target_dir']}")
        print(f"结论：{report['verdict_label']}")
        print(f"已扫描高危入口/文档：{len(report['scanned_files'])} 个")
        if report["pro_scanners_available"]:
            names = ", ".join(p["name"] for p in report["pro_scanners_available"])
            print(f"本机可用专业扫描器：{names}（建议追加深度 AST/污点扫描）")
        else:
            print("本机专业扫描器：未检测到 skillspector / agent-audit / agent-scan（不静默安装；请配合 10 维源码语义复核）")
        for f in report["findings"]:
            print(f"  [{f['severity']}] ({f['code']}) {f['source']}: {f['message']}")

    return 1 if report["verdict"] in {"HIGH", "CRITICAL"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
