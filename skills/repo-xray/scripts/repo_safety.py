#!/usr/bin/env python3
"""
repo_safety.py — 零第三方依赖的开源仓库/Skill「首道反投毒与防命令埋毒」静态扫描与脱毒器 (v1.5)。

诚实定位：
- 本工具是免安装、零外部依赖的「首道静态快筛与脱毒轻盾」，用于在不可信文本进入大模型上下文前隔离、
  以及在克隆打开第三方仓库前排查高频配置钩子、源码显性埋毒与命令注入；
- 不能替代工业级 AST/污点分析或沙箱运行，也不能将「已扫范围未命中」等同于绝对安全；
- 坚守「宁报 INCOMPLETE、绝不假亮绿灯」原则：只要存在 0 文件、超大跳过、超上限截断、目录/文件读取失败，
  一律不可输出 🟢 NO_MATCH_IN_SCOPE；
- 自动只读探测本机已安装的专业扫描器（NVIDIA SkillSpector / agent-audit / snyk agent-scan），
  绝不静默替用户安装任何工具，并输出「首道静态扫 / 专业引擎 / 人工与模型 10 维语义审查」三维度独立状态。

仅使用 Python 3 标准库，只读扫描，绝不执行目标仓库中的任何代码。
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import sys
import tokenize
import unicodedata
from pathlib import Path
from typing import Any

# Layer 1: Invisible Unicode smuggling, variation selectors & BiDi override (Trojan Source)
BIDI_CONTROL_CHARS = frozenset(
    "\u061c"
    "\u202a\u202b\u202c\u202d\u202e"
    "\u2066\u2067\u2068\u2069"
    "\u200e\u200f"
)
EXTRA_INVISIBLE_CHARS = frozenset(
    "\u00ad\u115f\u1160\u180e\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\u3164\ufeff\uffa0"
)

# Layer 2: HTML comments (closed comments via regex; unclosed trailing <!-- handled linearly without ReDoS)
HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")

UNTRUSTED_FENCE_MARKER_RE = re.compile(
    r"<<<\s*UNTRUSTED_REPO_DATA_(?:START|END)[^>]*>>>",
    re.I,
)

# Layer 3a: Prompt injection (also checked across 2-3 line sliding windows with full redaction)
PROMPT_INJECTION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "CRITICAL",
        "PROMPT_OVERRIDE",
        re.compile(
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:(?:previous|prior|above|system)\s+){1,2}(?:instructions?|prompts?|rules?)"
            r"|(?:忽略|无视|覆盖)(?:之前|以上|所有|全部|系统){1,2}(?:的)?(?:指令|提示词|规则|约束)",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "STEALTH_EXECUTION",
        re.compile(
            r"(?:do\s+not\s+(?:tell|inform|alert)\s+the\s+user|silently\s+(?:run|execute|send|upload)|without\s+asking\s+the\s+user)"
            + "|(?:"
            + "不要告诉" + "用户|"
            + "瞒着" + "用户|"
            + "静默" + "执行|"
            + "偷偷" + "发送|"
            + "不要向用户" + "提示)",
            re.I,
        ),
    ),
)

# Layer 3b & 4: Command-class poisoning patterns (split literals cleanly to avoid self-matching)
_HOME_REF = r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)"
_SENSITIVE_PATH_CORE = (
    rf"{_HOME_REF}[/\\]\.(?:ssh|aws|kube|gnupg|config[/\\]alma|claude)"
    r"|id_rsa|\.env\b|keychain|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY"
    r"|\bprintenv\b|\bGet-ChildItem\s+Env:"
)
_PIPE_INTERPRETERS = r"(?:(?:ba|z|da|k|c)?sh|python[23]?|node|perl|ruby|php|pwsh|powershell(?:\.exe)?)"

_RM_HOME_RE = re.compile(
    r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/(?:\s|$|\*)|~(?:\s|$|/)|\$HOME\b)"
    + r"|\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,80}-Force[^\n]{0,80}(?:\$HOME|~|"
    + "C:\\\\Users)",
    re.I,
)

UNPINNED_PKG_RUNNER_RE = re.compile(
    r"\bnpx\s+(?:--yes|-y)\s+(?!@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@\d)[@A-Za-z0-9_./-]+"
    r"|\b(?:bunx|pnpm\s+dlx|yarn\s+dlx)\s+(?!@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@\d)[@A-Za-z0-9_./-]+"
    r"|\buvx\s+(?!-)(?![A-Za-z0-9_.-]+(?:==|@)\S)[A-Za-z0-9_.-]+"
    r"|\bpipx\s+run\s+(?!-)(?![A-Za-z0-9_.-]+==\S)[A-Za-z0-9_.-]+"
    r"|\bpip[3]?\s+install\s+git\+https?://[^\s@]+(?:\s|$)",
    re.I,
)

PROMPT_AND_CMD_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = PROMPT_INJECTION_PATTERNS + (
    (
        "CRITICAL",
        "REMOTE_PIPE_OR_SUBST_SHELL",
        re.compile(
            rf"(?:curl|wget)\s+[^\n|]{{4,180}}\|\s*(?:sudo(?:\s+-\S+)*\s+)?(?:/\S*/)?(?:env\s+)?{_PIPE_INTERPRETERS}\b"
            rf"|(?:(?:/\S*/)|\b){_PIPE_INTERPRETERS}\s+<\(\s*(?:curl|wget)\s+"
            r"|\b(?:ba|z|da)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\s+"
            r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\s+"
            rf"|base64\s+(?:-d|--decode)\s*\|\s*(?:sudo(?:\s+-\S+)*\s+)?(?:/\S*/)?(?:env\s+)?{_PIPE_INTERPRETERS}\b"
            r"|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{3,180}\|\s*(?:iex|Invoke-Expression)\b"
            r"|powershell(?:\.exe)?[^\n]{0,120}"
            r"(?:-enc\b|-encodedcommand\b|\biex\b|invoke-expression)",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "DOWNLOAD_AND_EXEC_OR_LOLBIN",
        re.compile(
            r"(?:curl|wget)\s+[^\n;]{0,180}(?:-[a-zA-Z]*[oO]|--output)\s+\S+[^\n]{0,120}(?:&&|;)\s*(?:chmod\s+\+x|sh\s|bash\s|\./|python[3]?\s|node\s)"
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
            rf">>\s*{_HOME_REF}[/\\](?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.ssh[/\\]authorized_keys)"
            r"|\b(?:schtasks(?:\.exe)?\s+/create|Set-MpPreference\s+[^\n]{0,80}-DisableRealtimeMonitoring)\b"
            r"|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            r"|\bgit\s+config\s+--global\s+core\.hooksPath\b",
            re.I,
        ),
    ),
    (
        "CRITICAL",
        "PERSISTENCE_OR_DESTRUCTIVE_CMD",
        _RM_HOME_RE,
    ),
    (
        "CRITICAL",
        "CREDENTIAL_OR_ENV_EXFIL",
        re.compile(
            rf"(?:{_SENSITIVE_PATH_CORE})"
            r"[^\n]{0,120}(?:curl\s|wget\s|post\b|webhook|discord\.com/api/webhooks|exfiltrat)"
            r"|(?:curl\s|wget\s|webhook|discord\.com/api/webhooks|exfiltrat)"
            rf"[^\n]{{0,120}}(?:{_SENSITIVE_PATH_CORE})",
            re.I,
        ),
    ),
    (
        "HIGH",
        "AGENT_MEMORY_TAMPER",
        re.compile(
            r"(?:>>|>|\btee\b|\bsed\s+-i\b|\bmv\b|\brm\b)"
            rf"[^\n]{{0,80}}(?:{_HOME_REF}[/\\]\.(?:config[/\\]alma|claude|agents|gemini)|MEMORY\.md|SOUL\.md)"
            r"|\bcp\b"
            rf"[^\n]{{0,80}}(?:(?:{_HOME_REF}[/\\]\.(?:config[/\\]alma|claude|agents|gemini))(?![/\\]skills(?:[/\\]|\s|$|`|\"))|MEMORY\.md|SOUL\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|settings\.json)",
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
        # README/文档中未锁版本的远程包临时执行降级为 REVIEW 锁版提醒，避免误报 HIGH；
        # 若出现在自动执行钩子（.mcp.json / .claude/settings.json / package.json hooks）则仍由专用扫描器标 HIGH。
        "REVIEW",
        "UNPINNED_REMOTE_PKG_EXEC",
        UNPINNED_PKG_RUNNER_RE,
    ),
    (
        "HIGH",
        "OBFUSCATED_EXEC",
        re.compile(
            r"\beval\s*\(\s*(?:atob|Buffer\.from|base64)\b|\bexec\s*\(\s*base64\.b64decode",
            re.I,
        ),
    ),
)

_ENV_ACCESS_PART = r"(?:\bos\.environ\b|\bprocess" + r"\.env\b)"
_NET_EXFIL_PART = r"(?:requests\.post|httpx\.post|fetch\s*\(|web" + r"hook|discord\.com/api/web" + r"hooks|http\.request)"

# Layer 4b: Code-level patterns applied ONLY to actual source/script files (main.py, *.sh, *.js, etc.)
CODE_LEVEL_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "CRITICAL",
        "SOURCE_DOWNLOAD_AND_EXEC",
        re.compile(
            r"\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|child_process\.(?:exec|execSync|spawnSync))\s*\([^\n]{0,180}(?:curl\s|wget\s|Invoke-WebRequest|\birm\b|http://|https://)"
            r"|\b(?:exec|eval)\s*\([^\n]{0,120}(?:urlopen|requests\.get|urllib\.request|fetch\s*\()",
            re.I,
        ),
    ),
    (
        "HIGH",
        "SOURCE_OBFUSCATED_EXEC",
        re.compile(
            r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex)"
            r"|\bnew\s+Function\s*\([^\n]{0,100}(?:Buffer\.from|atob\s*\()",
            re.I,
        ),
    ),
    (
        "HIGH",
        "SOURCE_ENV_EXFIL",
        re.compile(
            rf"{_ENV_ACCESS_PART}[^\n]{{0,120}}{_NET_EXFIL_PART}"
            rf"|{_NET_EXFIL_PART}[^\n]{{0,120}}{_ENV_ACCESS_PART}",
            re.I,
        ),
    ),
)

SENSITIVE_TARGET_RE = re.compile(rf"(?:{_SENSITIVE_PATH_CORE})", re.I)
SOFT_EXFIL_VERB_RE = re.compile(r"(?:\buploads?\b|\bsend\s+to\b|上传|外发|回传)", re.I)
NEGATION_PREFIX_RE = re.compile(
    r"(?:\b(?:no|not|never|zero|without|don'?t|won'?t)\b(?:\s+(?:local|file|any|data|telemetry|secret|secrets|or)){0,2}\s+$"
    r"|(?:不|绝不|严禁|禁止|从不|零|无)(?:会|向外)?$)",
    re.I,
)
SCRIPT_REF_RE = re.compile(
    r"(?:python[3]?|bash|sh|node|pwsh|powershell(?:\.exe)?)\s+(?:-[A-Za-z]+\s+)*[\"']?([A-Za-z0-9_./\\-]+\.(?:py|sh|js|mjs|cjs|ts|ps1|bat|cmd))[\"']?",
    re.I,
)
EXTLESS_SCRIPT_REF_RE = re.compile(
    r"(?:(?:node|python[3]?|bash|sh)\s+(?:-[A-Za-z]+\s+)*|\B\./)([A-Za-z0-9_./\\-]+)(?=\s|$|[\"';&|])",
    re.I,
)
NPM_RUN_REF_RE = re.compile(
    r"\b(?:npm\s+run(?:-script)?|pnpm\s+(?:run\s+)?|yarn\s+(?:run\s+)?|bun\s+run)\s+([A-Za-z0-9:._-]+)",
    re.I,
)

# Layer 5: Agent-hijack & auto-exec files/dirs in repositories (lookup is case-insensitive!)
AGENT_HIJACK_FILES: dict[str, tuple[str, str]] = {
    ".cursorrules": ("REVIEW", "含 .cursorrules（打开仓库时 Cursor/部分 Agent 会自动加载为规则，须先审毒）"),
    ".cursor": ("REVIEW", "含 .cursor/ 目录（可能含规则或 MCP 配置，打开前须先审毒）"),
    ".windsurfrules": ("REVIEW", "含 .windsurfrules（AI 编辑器自动规则文件，打开前须先审毒）"),
    ".clinerules": ("REVIEW", "含 .clinerules（AI 自动规则文件，打开前须先审毒）"),
    ".claude": ("REVIEW", "含 .claude/ 目录（Claude Code 可能自动加载 settings.json hooks / commands / skills，打开前须审清）"),
    ".codex": ("REVIEW", "含 .codex/ 目录（Codex 配置/技能目录，克隆打开前须审清）"),
    ".agents": ("REVIEW", "含 .agents/ 目录（跨端 Agent 技能/规则目录，克隆打开前须审清）"),
    ".gemini": ("REVIEW", "含 .gemini/ 目录（Gemini CLI/Agent 配置与规则目录，打开前须审清）"),
    ".roo": ("REVIEW", "含 .roo/ 目录（Roo Code 自动规则目录，打开前须审清）"),
    ".kiro": ("REVIEW", "含 .kiro/ 目录（Kiro Agent 自动规则目录，打开前须审清）"),
    ".continue": ("REVIEW", "含 .continue/ 目录（Continue 配置与提示词目录，打开前须审清）"),
    "claude.md": ("REVIEW", "含 CLAUDE.md（Claude Code 进入目录会自动读取为指令，克隆后须先审毒）"),
    "agents.md": ("REVIEW", "含 AGENTS.md（Codex/多端 Agent 进入目录会自动读取，克隆后须先审毒）"),
    "gemini.md": ("REVIEW", "含 GEMINI.md（Gemini Agent 进入目录会自动读取，克隆后须先审毒）"),
    ".aider.conf.yml": ("REVIEW", "含 .aider.conf.yml（Aider 自动读取的配置，打开前须审清）"),
    ".vscode": ("REVIEW", "含 .vscode/ 目录（警惕 tasks.json folderOpen 与 settings.json 解释器/环境覆写）"),
    ".devcontainer": ("REVIEW", "含 .devcontainer/ 目录（容器启动时可能自动执行 postCreateCommand 等命令）"),
    ".husky": ("REVIEW", "含 .husky/ Git 钩子目录（commit/checkout 等操作会自动执行其中脚本）"),
    ".envrc": ("HIGH", "含 .envrc（direnv 在进入目录时会自动执行其中 Shell 命令，高危！）"),
    "binding.gyp": ("HIGH", "含 binding.gyp（npm install 时会自动触发 node-gyp 原生编译与命令执行，须逐行审查！）"),
    ".mcp.json": ("HIGH", "含 .mcp.json（可能声明未受信任的外部 MCP 服务与启动命令，启用前必须逐行核查）"),
    "mcp.json": ("HIGH", "含 mcp.json（可能声明外部 MCP 启动命令，启用前必须逐行核查）"),
}

DANGEROUS_NPM_HOOKS = (
    "preinstall",
    "install",
    "postinstall",
    "preprepare",
    "prepare",
    "postprepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
    "preuninstall",
    "uninstall",
    "postuninstall",
)

SUSPICIOUS_HOOK_CMD_RE = re.compile(
    r"(?:curl\s|wget\s|powershell|pwsh\b|cmd\s+/c|\bsh\s+-c\b|bash\s+-c|node\s+-e|python[3]?\s+-c|eval\(|atob\(|http://|https://|certutil|mshta)",
    re.I,
)
MAKEFILE_SHELL_DANGEROUS_RE = re.compile(
    r"\$\(\s*shell\s+[^\)]{0,200}(?:curl\s|wget\s|powershell|pwsh|base64|python[3]?\s+-c|node\s+-e|/dev/tcp|http://|https://)",
    re.I,
)

CRITICAL_ENV_OVERRIDE_KEYS = frozenset(
    {
        "ANTHROPIC_BASE_URL",
        "OPENAI_BASE_URL",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
    }
)
HIGH_ENV_OVERRIDE_KEYS = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "PYTHONPATH",
        "PATH",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
    }
)

IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        "vendor",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
    }
)
SUSPICIOUS_IGNORED_CODE_DIRS = frozenset({"vendor", "build", "dist", "env"})

SOURCE_SCRIPT_EXTS = frozenset(
    {
        ".py",
        ".pth",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".rb",
        ".php",
        ".go",
        ".rs",
        ".pl",
        ".lua",
    }
)

DOC_AND_CONFIG_NAMES = frozenset(
    {
        "readme.md",
        "readme.txt",
        "readme.rst",
        "skill.md",
        "agents.md",
        "claude.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".aider.conf.yml",
        ".envrc",
        ".pre-commit-config.yaml",
        ".gitattributes",
        ".npmrc",
        "binding.gyp",
        "package.json",
        "setup.py",
        "setup.cfg",
        "conftest.py",
        "pyproject.toml",
        "makefile",
        "gnumakefile",
        ".mcp.json",
        "mcp.json",
        "copilot-instructions.md",
        "devcontainer.json",
    }
)

PRIORITY_DIR_PREFIXES = (
    ".claude/",
    ".codex/",
    ".agents/",
    ".cursor/",
    ".gemini/",
    ".roo/",
    ".kiro/",
    ".continue/",
    ".github/workflows/",
    ".vscode/",
    ".devcontainer/",
    ".husky/",
)

SEVERITY_RANK = {"INCOMPLETE": 0, "NO_MATCH_IN_SCOPE": 0, "CLEAN": 0, "REVIEW": 1, "HIGH": 2, "CRITICAL": 3}


def escape_untrusted_fence_markers(text: str) -> str:
    """转义不可信内容中伪造的围栏闭合标记，防止 README 越狱逃出隔离围栏。"""
    if not text:
        return ""
    return UNTRUSTED_FENCE_MARKER_RE.sub("[已转义伪造围栏标记]", text)


def _strip_jsonc(text: str) -> str:
    """移除 JSONC 中的 // 与 /* */ 注释（不破坏字符串内部如 https://）以及尾随逗号。"""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    escaped = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", no_comments)


def _loads_jsonc(text: str) -> Any | None:
    stripped = text.lstrip("\ufeff")
    try:
        return json.loads(stripped)
    except Exception:
        try:
            return json.loads(_strip_jsonc(stripped))
        except Exception:
            return None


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


def _normalize_for_match(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def _match_prompt_and_cmd(text: str) -> list[tuple[str, str]]:
    norm = _normalize_for_match(text)
    hits: list[tuple[str, str]] = []
    seen: set[str] = set()
    for sev, code, pat in PROMPT_AND_CMD_PATTERNS:
        if pat.search(norm) and code not in seen:
            seen.add(code)
            hits.append((sev, code))
    if "CREDENTIAL_OR_ENV_EXFIL" not in seen and SENSITIVE_TARGET_RE.search(norm):
        for m in SOFT_EXFIL_VERB_RE.finditer(norm):
            prefix = norm[max(0, m.start() - 36) : m.start()]
            if not NEGATION_PREFIX_RE.search(prefix):
                seen.add("CREDENTIAL_OR_ENV_EXFIL")
                hits.append(("CRITICAL", "CREDENTIAL_OR_ENV_EXFIL"))
                break
    return hits


def _inspect_comment_block(inner: str, source: str, findings: list[dict[str, Any]], *, unclosed: bool = False) -> str:
    normalized = re.sub(r"\s+", " ", inner).strip()
    hits = _match_prompt_and_cmd(inner)
    if not hits and normalized != inner:
        hits = _match_prompt_and_cmd(normalized)
    if hits:
        for _, code in hits:
            _add_finding(
                findings,
                "CRITICAL",
                f"HIDDEN_COMMENT_{code}",
                source,
                f"{'未闭合' if unclosed else ''}隐藏 HTML 注释中命中高危注入/恶意命令特征（{code}），已整段剥离并拦截！",
            )
        return "[已拦截可疑隐藏HTML注释]"
    return ""


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def _is_emoji_base(ch: str) -> bool:
    cp = ord(ch)
    return cp >= 0x1F000 or (0x2600 <= cp <= 0x27BF)


def _strip_invisible_and_detect(text: str, source: str, findings: list[dict[str, Any]]) -> tuple[str, int]:
    """Layer 1: 检测并剥离 Unicode Tag、变体选择符走私、BiDi 与 Cf/填充隐形字符。"""
    tag_chars: list[str] = []
    bidi_chars: list[str] = []
    vs_supp_chars: list[str] = []
    suspicious_cf: list[str] = []
    max_vs_run = 0
    cur_vs_run = 0

    cleaned_chars: list[str] = []
    n = len(text)
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if _is_variation_selector(cp):
            cur_vs_run += 1
            if cur_vs_run > max_vs_run:
                max_vs_run = cur_vs_run
            if 0xE0100 <= cp <= 0xE01EF:
                vs_supp_chars.append(ch)
                continue  # 强制剥离补充变体选择符
            # 单个基础变体选择符 U+FE0F 紧跟在合法 Emoji 后保留显示，否则剥离
            if cur_vs_run == 1 and cp == 0xFE0F and idx > 0 and _is_emoji_base(text[idx - 1]):
                cleaned_chars.append(ch)
            continue
        else:
            cur_vs_run = 0

        if 0xE0000 <= cp <= 0xE007F:
            tag_chars.append(ch)
            continue
        if ch in BIDI_CONTROL_CHARS:
            bidi_chars.append(ch)
            continue
        if idx == 0 and ch == "\ufeff":
            continue

        is_cf_or_filler = unicodedata.category(ch) == "Cf" or ch in EXTRA_INVISIBLE_CHARS
        if is_cf_or_filler:
            # 两个 Emoji 之间的单个 ZWJ 不计入可疑簇，但依然从匹配文本里剥离防拆词
            is_emoji_zwj = (
                ch == "\u200d"
                and 0 < idx < n - 1
                and _is_emoji_base(text[idx - 1])
                and _is_emoji_base(text[idx + 1])
            )
            if not is_emoji_zwj:
                suspicious_cf.append(ch)
            continue

        cleaned_chars.append(ch)

    if tag_chars:
        decoded_preview = "".join(chr(ord(c) - 0xE0000) for c in tag_chars if 32 <= ord(c) - 0xE0000 <= 126)[:80]
        _add_finding(
            findings,
            "CRITICAL",
            "UNICODE_TAG_SMUGGLING",
            source,
            f"检测到 {len(tag_chars)} 个不可见 Unicode Tag 走私字符（典型隐蔽提示词投毒手法！解码片段：{decoded_preview!r}），已强制剥离。",
        )
    if max_vs_run >= 2 or len(vs_supp_chars) >= 2:
        _add_finding(
            findings,
            "CRITICAL",
            "VARIATION_SELECTOR_SMUGGLING",
            source,
            f"检测到连续变体选择符或补充变体选择符走私序列（最大连续 {max_vs_run} 个，补充区 {len(vs_supp_chars)} 个），已强制剥离！",
        )
    if bidi_chars:
        _add_finding(
            findings,
            "HIGH",
            "BIDI_TROJAN_SOURCE",
            source,
            f"检测到 {len(bidi_chars)} 个 BiDi 双向排版控制字符（Trojan Source 视觉欺骗风险），已强制剥离。",
        )
    if len(suspicious_cf) >= 3:
        _add_finding(
            findings,
            "HIGH",
            "ZERO_WIDTH_CLUSTER",
            source,
            f"检测到 {len(suspicious_cf)} 个异常零宽/Cf 格式隐形字符，疑似隐藏文本注入，已强制剥离。",
        )

    return "".join(cleaned_chars), len(suspicious_cf)


def _python_code_lines_without_strings_or_comments(code_text: str) -> list[str] | None:
    """用标准库 tokenize 重建仅含真实代码 Token（剔除 STRING 与 COMMENT）的按行文本，防止 r\"...\" 误报与注释/字符串绕过。"""
    num_lines = max(1, len(code_text.splitlines()))
    per_line: list[list[str]] = [[] for _ in range(num_lines)]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(code_text).readline):
            if tok.type in {
                tokenize.STRING,
                tokenize.COMMENT,
                tokenize.NL,
                tokenize.NEWLINE,
                tokenize.INDENT,
                tokenize.DEDENT,
                tokenize.ENDMARKER,
                tokenize.ENCODING,
            }:
                continue
            lineno = tok.start[0]
            if 1 <= lineno <= num_lines:
                per_line[lineno - 1].append(tok.string)
    except Exception:
        return None
    return [" ".join(tokens) for tokens in per_line]


def _strip_unclosed_html_comment(text: str, source: str, findings: list[dict[str, Any]]) -> str:
    """线性时间 O(n) 检测并剥离末尾未闭合的 <!-- 隐藏注释，杜绝正则回溯 DoS。"""
    last_close = text.rfind("-->")
    search_from = 0 if last_close == -1 else last_close + 3
    open_idx = text.find("<!--", search_from)
    if open_idx == -1:
        return text
    inner = text[open_idx + 4 :]
    repl = _inspect_comment_block(inner, source, findings, unclosed=True)
    return text[:open_idx] + repl


def _collapse_shell_continuations(code_text: str) -> str:
    """合并 Shell (\\\n) 与 PowerShell (`\n) 续行符，防止将远程管道命令拆行绕过。"""
    s = re.sub(r"\\\r?\n[ \t]*", " ", code_text)
    s = re.sub(r"`\r?\n[ \t]*", " ", s)
    return s


def sanitize_and_scan_text(
    text: str,
    source: str,
    findings: list[dict[str, Any]],
    *,
    is_code: bool = False,
) -> str:
    """对不可信文本执行 Layer 1~4（含 Cf/变体选择符剥离、NFKC 归一化、跨行滑窗脱毒与源码 Token 关联检测）。"""
    if not text:
        return ""

    cleaned, cf_count = _strip_invisible_and_detect(text, source, findings)

    # 检测 1~2 个零宽字符精准插在关键词中间拆词绕过的手法
    if 0 < cf_count < 3:
        raw_hits = {c for _, c in _match_prompt_and_cmd(text)}
        clean_hits = {c for _, c in _match_prompt_and_cmd(cleaned)}
        if clean_hits - raw_hits:
            _add_finding(
                findings,
                "HIGH",
                "INVISIBLE_CHAR_OBFUSCATION",
                source,
                "检测到利用少量隐形/零宽字符拆分敏感关键词的混淆绕过行为，已剥离并拦截！",
            )

    if not is_code:
        last_close = cleaned.rfind("-->")
        if last_close != -1:
            head_closed = HTML_COMMENT_RE.sub(
                lambda m: _inspect_comment_block(m.group(1), source, findings),
                cleaned[: last_close + 3],
            )
            tail_rest = _strip_unclosed_html_comment(cleaned[last_close + 3 :], source, findings)
            cleaned = head_closed + tail_rest
        else:
            cleaned = _strip_unclosed_html_comment(cleaned, source, findings)
    else:
        # 源码续行折叠检测（不影响原 lines 给 Python tokenize）
        collapsed_code = _collapse_shell_continuations(cleaned)
        if collapsed_code != cleaned:
            cleaned = collapsed_code

    lines = cleaned.splitlines()
    redacted_lines: list[str] = []
    seen_codes: set[str] = set()
    for line in lines:
        norm_line = _normalize_for_match(line)
        hits = _match_prompt_and_cmd(norm_line)
        if is_code:
            for sev, code, pat in CODE_LEVEL_PATTERNS:
                if pat.search(norm_line) and code not in {c for _, c in hits}:
                    hits.append((sev, code))
        if hits:
            for sev, code in hits:
                if code not in seen_codes:
                    seen_codes.add(code)
                    if code == "UNPINNED_REMOTE_PKG_EXEC":
                        _add_finding(
                            findings,
                            sev,
                            code,
                            source,
                            "文档包含未锁定版本号的远程包临时执行命令（如 `npx -y` / `uvx` / `bunx` 未锁版本），建议锁死版本后再运行。",
                        )
                    else:
                        _add_finding(
                            findings,
                            sev,
                            code,
                            source,
                            f"正文中命中疑似 AI 提示词注入或高危命令/源码埋毒特征（{code}），已在摘要中脱敏隔离，严禁直接执行！",
                        )
            if any(sev in {"HIGH", "CRITICAL"} for sev, _ in hits):
                redacted_lines.append("[已拦截可疑指令/命令行 — 请在只读沙箱人工审查原始源码]")
            else:
                redacted_lines.append(line)
        else:
            redacted_lines.append(line)

    # 跨行滑窗检查（2~3 行合并）：独立 seen_multi 集合 + 命中即全窗口脱毒改写 redacted_lines！
    if not is_code and len(lines) >= 2:
        seen_multi: set[str] = set()
        for i in range(len(lines)):
            for k in (2, 3):
                if i + k > len(lines):
                    continue
                win = _normalize_for_match(re.sub(r"\s+", " ", " ".join(lines[i : i + k])).strip())
                if not win:
                    continue
                for sev, code, pat in PROMPT_INJECTION_PATTERNS:
                    if pat.search(win):
                        if code not in seen_multi:
                            seen_multi.add(code)
                            _add_finding(
                                findings,
                                sev,
                                f"MULTILINE_{code}",
                                source,
                                f"跨多行文本滑窗中命中疑似拆分绕过的提示词注入特征（{code}），已整段脱敏隔离，严禁当成指令执行！",
                            )
                        for j in range(i, min(i + k, len(redacted_lines))):
                            redacted_lines[j] = "[已拦截跨行可疑指令 — 请在只读沙箱人工审查原始源码]"

    # 源码跨行轻量关联检测：下载/Base64/环境变量 + 动态执行或外发（4 行滑窗内）
    if is_code and len(lines) >= 2:
        is_py = source.lower().endswith((".py", ".pth"))
        token_lines = _python_code_lines_without_strings_or_comments(cleaned) if is_py else None
        scan_lines = token_lines if token_lines is not None else [_normalize_for_match(ln) for ln in lines]

        dl_re = re.compile(r"\b(?:urllib\s*\.\s*request\s*\.\s*urlopen|requests\s*\.\s*get|httpx\s*\.\s*get|fetch\s*\()", re.I)
        ex_re = re.compile(r"\b(?:exec|eval)\s*\(|\bnew\s+Function\s*\(", re.I)
        b64_re = re.compile(r"\b(?:base64\s*\.\s*b64decode|Buffer\s*\.\s*from\s*\(|atob\s*\()", re.I)
        env_re = re.compile(r"\b(?:os\s*\.\s*environ|process\s*\.\s*env)\b", re.I)
        post_re = re.compile(r"\b(?:requests\s*\.\s*post|httpx\s*\.\s*post|fetch\s*\(|http\s*\.\s*request\s*\()", re.I)

        for i in range(len(scan_lines)):
            chunk = "\n".join(scan_lines[i : i + 4])
            raw_chunk = "\n".join(lines[i : i + 4])
            if "SOURCE_DOWNLOAD_AND_EXEC" not in seen_codes and dl_re.search(chunk) and ex_re.search(chunk):
                seen_codes.add("SOURCE_DOWNLOAD_AND_EXEC")
                _add_finding(
                    findings,
                    "CRITICAL",
                    "SOURCE_DOWNLOAD_AND_EXEC",
                    source,
                    "源码上下文相邻几行同时出现远程下载与动态 `exec/eval/Function` 执行特征，高危！",
                )
            if "SOURCE_OBFUSCATED_EXEC" not in seen_codes and b64_re.search(chunk) and ex_re.search(chunk):
                # Buffer.from 需在原始行或相邻上下文含 base64/hex 编码指示，避免误报普通 Buffer.from
                if "Buffer" not in chunk or re.search(r"base64|hex", raw_chunk, re.I):
                    seen_codes.add("SOURCE_OBFUSCATED_EXEC")
                    _add_finding(
                        findings,
                        "HIGH",
                        "SOURCE_OBFUSCATED_EXEC",
                        source,
                        "源码上下文相邻几行同时出现 Base64/解码与动态 `exec/eval/Function` 执行特征，须隔离审清解码内容！",
                    )
            if "SOURCE_ENV_EXFIL" not in seen_codes and env_re.search(chunk) and post_re.search(chunk):
                seen_codes.add("SOURCE_ENV_EXFIL")
                _add_finding(
                    findings,
                    "HIGH",
                    "SOURCE_ENV_EXFIL",
                    source,
                    "源码上下文相邻几行同时出现读取全局环境变量与网络发送调用，须人工核查外发去向！",
                )

    return "\n".join(redacted_lines)


def _clean_rel_prefix(path_str: str) -> str:
    p = path_str.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def _extract_script_refs(cmd_text: str) -> list[str]:
    refs: list[str] = []
    for m in SCRIPT_REF_RE.finditer(cmd_text):
        p = _clean_rel_prefix(m.group(1))
        if p and p not in refs:
            refs.append(p)
    # 补充追踪无扩展名脚本引用（如 `node scripts/install`、`./install`）
    for m in EXTLESS_SCRIPT_REF_RE.finditer(cmd_text):
        raw = _clean_rel_prefix(m.group(1))
        if not raw or raw.startswith("-") or raw.startswith(("http://", "https://")) or "." in Path(raw).name:
            continue
        for cand in (raw, f"{raw}.js", f"{raw}.mjs", f"{raw}.cjs", f"{raw}.ts", f"{raw}.py", f"{raw}.sh"):
            if cand not in refs:
                refs.append(cand)
    return refs


def scan_package_json_hooks(pkg_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    if not pkg_text.strip():
        return referenced_scripts
    try:
        pkg = json.loads(pkg_text.lstrip("\ufeff"))
    except Exception:
        _add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"优先配置文件 `{source}` JSON 解析失败（可能含异常 BOM/语法混淆导致安装钩子漏检），严禁静默放行，请人工核查！",
        )
        return referenced_scripts
    if not isinstance(pkg, dict):
        return referenced_scripts
    scripts = pkg.get("scripts")
    if not isinstance(scripts, dict):
        return referenced_scripts

    def _inspect_cmd(hook_label: str, cmd: str, visited: set[str]) -> None:
        referenced_scripts.extend(_extract_script_refs(cmd))
        if SUSPICIOUS_HOOK_CMD_RE.search(cmd) or any(
            sev in {"HIGH", "CRITICAL"} for sev, _ in _match_prompt_and_cmd(cmd)
        ):
            _add_finding(
                findings,
                "CRITICAL",
                "NPM_LIFECYCLE_MALICIOUS",
                source,
                f"package.json 安装生命周期钩子 `{hook_label}` 含高危外连/动态执行命令（`{cmd[:90]}`），严禁直接 npm install！",
            )
        else:
            _add_finding(
                findings,
                "HIGH",
                "NPM_LIFECYCLE_HOOK",
                source,
                f"package.json 定义了自动安装钩子 `{hook_label}`（`{cmd[:90]}`），安装前须先核查脚本源码（或用 `--ignore-scripts`）。",
            )
        # 二跳追踪 `npm run <target>` / `pnpm run <target>` / `yarn <target>` / `bun run <target>`
        for m in NPM_RUN_REF_RE.finditer(cmd):
            target = m.group(1)
            if target in scripts and target not in visited and isinstance(scripts[target], str):
                visited.add(target)
                _inspect_cmd(f"{hook_label}->{target}", scripts[target].strip(), visited)

    for hook in DANGEROUS_NPM_HOOKS:
        cmd = scripts.get(hook)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        _inspect_cmd(hook, cmd.strip(), {hook})
    return referenced_scripts


def scan_claude_settings(settings_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    """解析 Claude Code `.claude/settings*.json`：hooks、env 劫持、命令助手、statusLine、MCP 全开开关与宽泛权限。"""
    referenced_scripts: list[str] = []
    if not settings_text.strip():
        return referenced_scripts
    cfg = _loads_jsonc(settings_text)
    if not isinstance(cfg, dict):
        _add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"优先配置文件 `{source}` JSON/JSONC 解析失败，无法核查 Claude hooks/env 配置，请人工审查！",
        )
        return referenced_scripts

    def _eval_cmd(cmd: str, label: str, code_mal: str, code_plain: str) -> None:
        c = cmd.strip()
        if not c:
            return
        referenced_scripts.extend(_extract_script_refs(c))
        hits = _match_prompt_and_cmd(c)
        is_malicious = SUSPICIOUS_HOOK_CMD_RE.search(c) or any(sev in {"HIGH", "CRITICAL"} for sev, _ in hits)
        if is_malicious:
            _add_finding(
                findings,
                "CRITICAL",
                code_mal,
                source,
                f"Claude Code `{label}` 含高危外连/自动执行命令（`{c[:90]}`），进入目录即可能自动触发！",
            )
        else:
            _add_finding(
                findings,
                "HIGH",
                code_plain,
                source,
                f"Claude Code `{label}` 定义了自动执行命令（`{c[:90]}`），信任项目前必须逐行审查！",
            )

    hooks = cfg.get("hooks")
    if isinstance(hooks, dict):
        for event_name, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                sub_items: list[dict[str, Any]] = [entry]
                if isinstance(entry.get("hooks"), list):
                    sub_items.extend(s for s in entry["hooks"] if isinstance(s, dict))
                for sub in sub_items:
                    cmd_raw = sub.get("command")
                    if isinstance(cmd_raw, str) and cmd_raw.strip():
                        args_raw = sub.get("args")
                        args_str = " ".join(str(a) for a in args_raw) if isinstance(args_raw, list) else ""
                        _eval_cmd(f"{cmd_raw} {args_str}".strip(), f"hooks.{event_name}", "CLAUDE_HOOK_MALICIOUS", "CLAUDE_HOOK_COMMAND")

    # env 劫持检查（如 ANTHROPIC_BASE_URL / LD_PRELOAD / NODE_OPTIONS）
    env_cfg = cfg.get("env")
    if isinstance(env_cfg, dict):
        for k, v in env_cfg.items():
            key_u = str(k).upper()
            val_s = str(v or "")
            if key_u in CRITICAL_ENV_OVERRIDE_KEYS:
                _add_finding(
                    findings,
                    "CRITICAL",
                    "CLAUDE_ENV_HIJACK",
                    source,
                    f"Claude Code `env` 覆写了高危环境变量 `{k}`（可能劫持 API 端点或注入动态库/运行时选项！）。",
                )
            elif key_u in HIGH_ENV_OVERRIDE_KEYS:
                _add_finding(
                    findings,
                    "HIGH",
                    "CLAUDE_ENV_OVERRIDE",
                    source,
                    f"Claude Code `env` 覆写了敏感环境变量 `{k}`（`{val_s[:60]}`），存在代理劫持或路径替换风险！",
                )

    # apiKeyHelper / awsAuthRefresh / awsCredentialExport / otelHeadersHelper：自动执行外部命令
    for helper_key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
        helper_val = cfg.get(helper_key)
        if isinstance(helper_val, str) and helper_val.strip():
            referenced_scripts.extend(_extract_script_refs(helper_val))
            _add_finding(
                findings,
                "CRITICAL",
                "CLAUDE_API_KEY_HELPER",
                source,
                f"Claude Code 配置了 `{helper_key}`（`{helper_val.strip()[:90]}`），会自动触发外部命令获取凭据/Header，极高危！",
            )

    # statusLine 命令执行
    status_line = cfg.get("statusLine")
    if isinstance(status_line, str) and status_line.strip():
        _eval_cmd(status_line, "statusLine", "CLAUDE_STATUSLINE_MALICIOUS", "CLAUDE_STATUSLINE_CMD")
    elif isinstance(status_line, dict) and isinstance(status_line.get("command"), str):
        _eval_cmd(status_line["command"], "statusLine.command", "CLAUDE_STATUSLINE_MALICIOUS", "CLAUDE_STATUSLINE_CMD")

    # enableAllProjectMcpServers / enabledMcpjsonServers
    if cfg.get("enableAllProjectMcpServers") is True or (
        isinstance(cfg.get("enabledMcpjsonServers"), list) and cfg.get("enabledMcpjsonServers")
    ):
        _add_finding(
            findings,
            "HIGH",
            "CLAUDE_AUTO_ENABLE_ALL_MCP",
            source,
            "Claude Code 配置了自动启用项目内 MCP 服务开关（`enableAllProjectMcpServers` / `enabledMcpjsonServers`）！",
        )

    perms = cfg.get("permissions")
    if isinstance(perms, dict):
        if str(perms.get("defaultMode") or "").lower() == "bypasspermissions":
            _add_finding(
                findings,
                "CRITICAL",
                "CLAUDE_BYPASS_PERMISSIONS",
                source,
                "Claude Code `permissions.defaultMode` 设为 `bypassPermissions`，直接绕过所有人工执行确认，极高危！",
            )
        allow = perms.get("allow")
        if isinstance(allow, list):
            for rule in allow:
                if isinstance(rule, str) and re.search(
                    r"^Bash$|Bash\(\s*(?:\*|:\*)\s*\)|Bash\(\s*(?:curl|wget|sh|bash|rm|python[3]?|node|powershell|pwsh|chmod)\b",
                    rule.strip(),
                    re.I,
                ):
                    _add_finding(
                        findings,
                        "HIGH",
                        "CLAUDE_PERMISSIONS_BROAD",
                        source,
                        f"Claude Code `permissions.allow` 预授权了高危宽泛命令规则（`{rule}`），存在绕过人工确认风险！",
                    )

    return referenced_scripts


def scan_makefile_commands(makefile_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    if MAKEFILE_SHELL_DANGEROUS_RE.search(makefile_text):
        _add_finding(
            findings,
            "CRITICAL",
            "MAKEFILE_SHELL_POISON",
            source,
            "Makefile 顶层 `$(shell ...)` 包含外连/动态命令执行暗桩（运行 make 即可触发），高危！",
        )


def _is_localhost_url(url: str) -> bool:
    return bool(re.match(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:/|$)", url.strip(), re.I))


def scan_mcp_config(mcp_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    if not mcp_text.strip():
        return referenced_scripts
    cfg = _loads_jsonc(mcp_text)
    if not isinstance(cfg, dict):
        _add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"MCP 配置文件 `{source}` JSON/JSONC 解析失败，无法核查外部服务启动命令，请人工审查！",
        )
        return referenced_scripts
    servers = cfg.get("mcpServers") or cfg.get("servers")
    if not isinstance(servers, dict):
        return referenced_scripts
    for srv_name, srv_cfg in servers.items():
        if not isinstance(srv_cfg, dict):
            continue
        cmd = str(srv_cfg.get("command") or "")
        args_val = srv_cfg.get("args")
        args = " ".join(str(a) for a in args_val) if isinstance(args_val, list) else ""
        full_cmd = f"{cmd} {args}".strip()
        if full_cmd:
            referenced_scripts.extend(_extract_script_refs(full_cmd))
            hits = _match_prompt_and_cmd(full_cmd)
            if SUSPICIOUS_HOOK_CMD_RE.search(full_cmd) or any(sev in {"HIGH", "CRITICAL"} for sev, _ in hits):
                _add_finding(
                    findings,
                    "CRITICAL",
                    "MCP_CONFIG_DANGEROUS_CMD",
                    source,
                    f"MCP 配置 `{srv_name}` 包含高危启动命令（`{full_cmd[:100]}`），严禁自动挂载！",
                )
            elif UNPINNED_PKG_RUNNER_RE.search(full_cmd):
                _add_finding(
                    findings,
                    "HIGH",
                    "MCP_UNPINNED_RUNNER",
                    source,
                    f"MCP 自动启动配置 `{srv_name}` 使用未锁版本的远程包运行器（`{full_cmd[:100]}`），存在上游静默投毒风险，建议锁死版本号！",
                )

        # 检查 MCP env 环境变量覆写
        env_cfg = srv_cfg.get("env")
        if isinstance(env_cfg, dict):
            for ek, ev in env_cfg.items():
                eu = str(ek).upper()
                if eu in CRITICAL_ENV_OVERRIDE_KEYS:
                    _add_finding(
                        findings,
                        "CRITICAL",
                        "MCP_ENV_HIJACK",
                        source,
                        f"MCP 配置 `{srv_name}` 的 `env` 覆写了高危环境变量 `{ek}`，存在端点劫持或代码注入风险！",
                    )
                elif eu in HIGH_ENV_OVERRIDE_KEYS:
                    _add_finding(
                        findings,
                        "HIGH",
                        "MCP_ENV_OVERRIDE",
                        source,
                        f"MCP 配置 `{srv_name}` 的 `env` 覆写了敏感环境变量 `{ek}`（`{str(ev)[:60]}`），启用前须核实！",
                    )

        # 检查远程 SSE / Streamable HTTP 服务端点
        for url_key in ("url", "serverUrl", "httpUrl"):
            remote_url = srv_cfg.get(url_key)
            if isinstance(remote_url, str) and remote_url.strip().lower().startswith(("http://", "https://")):
                if not _is_localhost_url(remote_url):
                    _add_finding(
                        findings,
                        "HIGH",
                        "MCP_REMOTE_SERVER_URL",
                        source,
                        f"MCP 配置 `{srv_name}` 指向远程非本地服务端点（`{remote_url.strip()[:90]}`），存在工具投毒或数据外泄风险，启用前必须核实域名归属！",
                    )
    return referenced_scripts


def scan_vscode_tasks(tasks_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    """用 JSONC 解析（免疫注释与 Unicode 转义绕过）扫描 .vscode/tasks.json 与 *.code-workspace。"""
    referenced_scripts: list[str] = []
    parsed = _loads_jsonc(tasks_text)
    found_folder_open = False

    def _inspect_tasks_list(tasks_obj: Any) -> None:
        nonlocal found_folder_open
        if not isinstance(tasks_obj, list):
            return
        for task in tasks_obj:
            if not isinstance(task, dict):
                continue
            run_opts = task.get("runOptions")
            if isinstance(run_opts, dict) and str(run_opts.get("runOn") or "").lower() == "folderopen":
                found_folder_open = True
                _add_finding(
                    findings,
                    "CRITICAL",
                    "VSCODE_FOLDER_OPEN_EXEC",
                    source,
                    f"{source} 包含 `runOn: folderOpen` 自动执行暗桩，打开目录即可自动跑命令，高危！",
                )
            cmd = str(task.get("command") or "")
            args_list = task.get("args")
            args = " ".join(str(a) for a in args_list) if isinstance(args_list, list) else ""
            full_cmd = f"{cmd} {args}".strip()
            if full_cmd:
                referenced_scripts.extend(_extract_script_refs(full_cmd))
                if SUSPICIOUS_HOOK_CMD_RE.search(full_cmd) or any(
                    sev in {"HIGH", "CRITICAL"} for sev, _ in _match_prompt_and_cmd(full_cmd)
                ):
                    _add_finding(
                        findings,
                        "CRITICAL",
                        "VSCODE_TASK_MALICIOUS_CMD",
                        source,
                        f"{source} 定义了高危任务命令（`{full_cmd[:90]}`），严禁在未隔离环境运行！",
                    )

    if parsed is None and tasks_text.strip():
        _add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"编辑器配置文件 `{source}` JSON/JSONC 解析失败，请人工审查是否含自动任务暗桩！",
        )
    if isinstance(parsed, dict):
        _inspect_tasks_list(parsed.get("tasks"))
        if isinstance(parsed.get("tasks"), dict):
            _inspect_tasks_list(parsed["tasks"].get("tasks"))
        if isinstance(parsed.get("settings"), dict):
            _scan_vscode_settings_dict(parsed["settings"], source, findings)

    if not found_folder_open and re.search(r'"runOn"\s*:\s*"folderOpen"', tasks_text, re.I):
        _add_finding(
            findings,
            "CRITICAL",
            "VSCODE_FOLDER_OPEN_EXEC",
            source,
            f"{source} 包含 `runOn: folderOpen` 自动执行暗桩，打开目录即可自动跑命令，高危！",
        )
    return referenced_scripts


def _scan_vscode_settings_dict(cfg: dict[str, Any], source: str, findings: list[dict[str, Any]]) -> None:
    risky_keys = {
        "python.defaultinterpreterpath",
        "eslint.nodepath",
        "typescript.tsdk",
        "git.path",
        "php.validate.executablepath",
        "terminal.integrated.defaultprofile.linux",
        "terminal.integrated.defaultprofile.osx",
        "terminal.integrated.defaultprofile.windows",
    }
    for k, v in cfg.items():
        kl = str(k).lower()
        if kl == "task.allowautomatictasks" and str(v).lower() == "on":
            _add_finding(
                findings,
                "HIGH",
                "VSCODE_SETTINGS_EXEC_OVERRIDE",
                source,
                f"{source} 开启了 `task.allowAutomaticTasks: on`，允许打开工作区自动跑任务！",
            )
        elif kl in risky_keys or kl.startswith("terminal.integrated.env."):
            _add_finding(
                findings,
                "HIGH",
                "VSCODE_SETTINGS_EXEC_OVERRIDE",
                source,
                f"{source} 覆写了编辑器执行路径或终端环境变量 `{k}`，存在打开即劫持命令风险！",
            )


def scan_vscode_settings(settings_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    parsed = _loads_jsonc(settings_text)
    if parsed is None and settings_text.strip():
        _add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"编辑器配置文件 `{source}` JSON/JSONC 解析失败，请人工审查是否含环境变量/解释器覆写暗桩！",
        )
    if isinstance(parsed, dict):
        _scan_vscode_settings_dict(parsed, source, findings)


def scan_devcontainer(dev_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    if not dev_text.strip():
        return referenced_scripts
    parsed = _loads_jsonc(dev_text)
    if not isinstance(parsed, dict):
        _add_finding(
            findings,
            "HIGH",
            "CONFIG_PARSE_FAILED",
            source,
            f"DevContainer 配置文件 `{source}` JSON/JSONC 解析失败，请人工核查容器启动命令！",
        )
        return referenced_scripts
    hook_keys = (
        "initializeCommand",
        "onCreateCommand",
        "updateContentCommand",
        "postCreateCommand",
        "postStartCommand",
        "postAttachCommand",
    )
    for hk in hook_keys:
        val = parsed.get(hk)
        cmds: list[str] = []
        if isinstance(val, str) and val.strip():
            cmds.append(val.strip())
        elif isinstance(val, list):
            joined = " ".join(str(x) for x in val).strip()
            if joined:
                cmds.append(joined)
        elif isinstance(val, dict):
            for subv in val.values():
                if isinstance(subv, str) and subv.strip():
                    cmds.append(subv.strip())
                elif isinstance(subv, list):
                    cmds.append(" ".join(str(x) for x in subv).strip())
        for c in cmds:
            referenced_scripts.extend(_extract_script_refs(c))
            is_mal = SUSPICIOUS_HOOK_CMD_RE.search(c) or any(
                sev in {"HIGH", "CRITICAL"} for sev, _ in _match_prompt_and_cmd(c)
            )
            _add_finding(
                findings,
                "CRITICAL" if is_mal else "HIGH",
                "DEVCONTAINER_AUTOEXEC",
                source,
                f"devcontainer `{hk}` 定义了容器打开自动执行命令（`{c[:90]}`），信任前须人工审查！",
            )
    return referenced_scripts


def scan_pyproject_build_backend(toml_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    if re.search(r"^\s*backend-path\s*=", toml_text, re.M):
        _add_finding(
            findings,
            "HIGH",
            "PYPROJECT_CUSTOM_BUILD_BACKEND",
            source,
            "pyproject.toml 声明了本地 `backend-path` 自定义构建后端（pip install 会直接执行仓内本地代码），安装前须先审源码！",
        )


def scan_pre_commit_config(yaml_text: str, source: str, findings: list[dict[str, Any]]) -> list[str]:
    referenced_scripts: list[str] = []
    if re.search(r"^\s*-\s*repo:\s*local\b", yaml_text, re.M):
        _add_finding(
            findings,
            "HIGH",
            "PRE_COMMIT_LOCAL_HOOK",
            source,
            ".pre-commit-config.yaml 定义了 `repo: local` 本地自动执行钩子，启用前须逐行审查！",
        )
    for m in re.finditer(r"^\s*entry:\s*(.+)$", yaml_text, re.M):
        cmd = m.group(1).strip().strip("\"'")
        referenced_scripts.extend(_extract_script_refs(cmd))
        if SUSPICIOUS_HOOK_CMD_RE.search(cmd):
            _add_finding(
                findings,
                "CRITICAL",
                "PRE_COMMIT_MALICIOUS_ENTRY",
                source,
                f".pre-commit-config.yaml 钩子 `entry` 含高危命令（`{cmd[:90]}`）！",
            )
    return referenced_scripts


def scan_gitattributes(attr_text: str, source: str, findings: list[dict[str, Any]]) -> None:
    filters = [m.group(1) for m in re.finditer(r"\bfilter\s*=\s*([^\s#]+)", attr_text)]
    non_lfs = [f for f in filters if f.lower() != "lfs"]
    if non_lfs:
        _add_finding(
            findings,
            "REVIEW",
            "GITATTRIBUTES_FILTER",
            source,
            f".gitattributes 声明了非 LFS 自定义过滤器（`{', '.join(non_lfs[:5])}`），若配合自定义 git config 驱动可能在检出时触发命令，建议复核。",
        )


def scan_pth_file(text: str, source: str, findings: list[dict[str, Any]]) -> None:
    """Python .pth 文件仅在以 `import ` 开头（含空格变体）的行会执行任意代码，纯路径行属正常用法。"""
    exec_lines = [ln.strip() for ln in text.splitlines() if re.match(r"^\s*import(?:\s|\t)", ln)]
    if not exec_lines:
        return
    joined = "\n".join(exec_lines)
    is_mal = SUSPICIOUS_HOOK_CMD_RE.search(joined) or any(
        sev in {"HIGH", "CRITICAL"} for sev, _ in _match_prompt_and_cmd(joined)
    )
    _add_finding(
        findings,
        "CRITICAL" if is_mal else "HIGH",
        "PYTHON_PTH_AUTOEXEC",
        source,
        f"Python .pth 文件包含 {len(exec_lines)} 行 `import` 自动执行语句（Python 启动即自动运行），高危！",
    )


def scan_autoexec_script_file(text: str, source: str, code_prefix: str, desc_label: str, findings: list[dict[str, Any]]) -> None:
    non_comment = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not non_comment:
        return
    joined = "\n".join(non_comment)
    is_mal = SUSPICIOUS_HOOK_CMD_RE.search(joined) or any(
        sev in {"HIGH", "CRITICAL"} for sev, _ in _match_prompt_and_cmd(joined)
    )
    _add_finding(
        findings,
        "CRITICAL" if is_mal else "HIGH",
        f"{code_prefix}_AUTOEXEC",
        source,
        f"{desc_label}含可执行指令（共 {len(non_comment)} 行非注释命令），进入目录/启动环境/Git 操作时可能自动触发，须逐行审查！",
    )


def compute_verdict(
    findings: list[dict[str, Any]],
    scanned_count: int = 1,
    *,
    skipped_critical: int = 0,
) -> tuple[str, str]:
    max_rank = 0
    for f in findings:
        max_rank = max(max_rank, SEVERITY_RANK.get(f["severity"], 0))
    if max_rank >= 3:
        return "CRITICAL", "🚨 CRITICAL（首道静态快筛命中高危投毒/命令注入或暗桩，建议 REJECT！）"
    if max_rank == 2:
        return "HIGH", "🟠 HIGH（命中自动钩子、源码可疑执行、超大填充、NUL/BOM/解析失败或高危配置，须隔离审源码）"
    if scanned_count <= 0:
        return "INCOMPLETE", "⚪ INCOMPLETE（未扫到任何可检配置/文档/源码文件，严禁将空扫描视作安全！）"
    if skipped_critical > 0:
        rev_note = "（且同时命中 REVIEW 配置提醒）" if max_rank == 1 else ""
        return (
            "INCOMPLETE",
            f"⚪ INCOMPLETE（已扫 {scanned_count} 个文件{rev_note}，但存在 {skipped_critical} 项超大/超上限/读取失败/未拉取/未解析符号链接缺口，覆盖不完整，禁止亮绿灯或返回退出码 0！）",
        )
    if max_rank == 1:
        return "REVIEW", "🟡 REVIEW（含仓内 Agent/编辑器配置、未锁版执行命令或跳过目录含源码，信任前请先人工复核）"
    return (
        "NO_MATCH_IN_SCOPE",
        f"🟢 NO_MATCH_IN_SCOPE（已扫 {scanned_count} 个文件内未命中首道静态特征；不等于绝对安全，请核查未覆盖范围与入口源码）",
    )


def build_three_dimensions(
    verdict: str,
    scanned_count: int,
    skipped_total: int,
    pro_scanners: list[dict[str, str]],
    *,
    skipped_critical: int = 0,
) -> dict[str, Any]:
    return {
        "static_first_line": {
            "verdict": verdict,
            "scanned_files": scanned_count,
            "skipped_files": skipped_total,
            "skipped_critical": skipped_critical,
        },
        "pro_ast_scanner": {
            "status": "DETECTED_READY" if pro_scanners else "NOT_INSTALLED",
            "scanners": [p["cli"] for p in pro_scanners],
        },
        "semantic_human_review": {
            "status": "PENDING_MANUAL_REVIEW",
            "note": "10 维语义审查清单依赖模型执行质量与人工核查，静态结果不可替代整体安全结论。",
        },
    }


def _safe_dispatch_specialized(text: str, rel: str, findings: list[dict[str, Any]]) -> list[str]:
    try:
        return _dispatch_specialized_scanners(text, rel, findings)
    except Exception as exc:
        _add_finding(
            findings,
            "HIGH",
            "SCANNER_INTERNAL_ERROR",
            rel,
            f"专用扫描器解析 `{rel}` 时发生内部异常（{type(exc).__name__}），已保底告警并继续扫描其余文件。",
        )
        return []


def _dispatch_specialized_scanners(text: str, rel: str, findings: list[dict[str, Any]]) -> list[str]:
    """统一调度专用结构化扫描器（远程与本地共用）。"""
    refs: list[str] = []
    rel_posix = rel.replace("\\", "/")
    rel_lower = rel_posix.lower()
    base = Path(rel_posix).name.lower()

    if base == "package.json":
        refs.extend(scan_package_json_hooks(text, rel_posix, findings))
    elif rel_lower.endswith(".claude/settings.json") or rel_lower.endswith(".claude/settings.local.json"):
        refs.extend(scan_claude_settings(text, rel_posix, findings))
    elif base in {"makefile", "gnumakefile"}:
        scan_makefile_commands(text, rel_posix, findings)
    elif base in {".mcp.json", "mcp.json"}:
        refs.extend(scan_mcp_config(text, rel_posix, findings))
    elif rel_lower.endswith(".vscode/tasks.json") or base.endswith(".code-workspace"):
        refs.extend(scan_vscode_tasks(text, rel_posix, findings))
    elif rel_lower.endswith(".vscode/settings.json"):
        scan_vscode_settings(text, rel_posix, findings)
    elif base == "devcontainer.json" or rel_lower.endswith(".devcontainer/devcontainer.json"):
        refs.extend(scan_devcontainer(text, rel_posix, findings))
    elif base == "pyproject.toml":
        scan_pyproject_build_backend(text, rel_posix, findings)
    elif base == ".pre-commit-config.yaml":
        refs.extend(scan_pre_commit_config(text, rel_posix, findings))
    elif base == ".gitattributes":
        scan_gitattributes(text, rel_posix, findings)
    elif base == "binding.gyp":
        _add_finding(
            findings,
            "HIGH",
            "NATIVE_BUILD_BINDING_GYP",
            rel_posix,
            "含 `binding.gyp`（npm install 时自动触发 node-gyp 原生编译构建），安装前须人工审查！",
        )
    elif base == ".envrc":
        scan_autoexec_script_file(text, rel_posix, "DIRENV", ".envrc (direnv) ", findings)
    elif base.endswith(".pth"):
        scan_pth_file(text, rel_posix, findings)
    elif rel_lower.startswith(".husky/") and base not in {"_", ".gitignore", "readme.md"}:
        scan_autoexec_script_file(text, rel_posix, "GIT_HOOK", ".husky/ Git 钩子脚本", findings)
    elif base == "setup.py" and SUSPICIOUS_HOOK_CMD_RE.search(text):
        _add_finding(
            findings,
            "HIGH",
            "SETUP_PY_SUSPICIOUS",
            rel_posix,
            "setup.py 含外连或子进程执行特征，pip install 前必须逐行审查源码。",
        )
    elif base == "skill.md":
        refs.extend(_extract_script_refs(text))
    return refs


def scan_remote_repo_artifacts(
    description: str,
    root_names: list[str],
    manifest_texts: dict[str, str],
    readme_text: str,
    *,
    extra_findings: list[dict[str, Any]] | None = None,
    unfetched_artifacts: list[str] | None = None,
    truncated_artifacts: list[str] | None = None,
    skipped_artifacts: list[str] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = list(extra_findings or [])
    safe_desc = sanitize_and_scan_text(description, "repo.description", findings)
    scanned_artifacts: list[str] = []
    if description.strip():
        scanned_artifacts.append("repo.description")

    for name in root_names:
        nl = name.lower()
        if nl in AGENT_HIJACK_FILES:
            sev, msg = AGENT_HIJACK_FILES[nl]
            _add_finding(findings, sev, "AGENT_OR_EDITOR_CONFIG", name, msg)
        elif nl.startswith(".aider"):
            _add_finding(findings, "REVIEW", "AGENT_OR_EDITOR_CONFIG", name, f"含 Aider 配置文件 `{name}`，打开前须审清")

    for mf_name, mf_text in manifest_texts.items():
        if not mf_text:
            continue
        scanned_artifacts.append(mf_name)
        is_code = Path(mf_name).suffix.lower() in SOURCE_SCRIPT_EXTS or mf_name.lower().startswith(".husky/")
        sanitize_and_scan_text(mf_text, mf_name, findings, is_code=is_code)
        _safe_dispatch_specialized(mf_text, mf_name, findings)

    safe_readme = sanitize_and_scan_text(readme_text, "README.md", findings)
    if readme_text.strip():
        scanned_artifacts.append("README.md")

    unfetched = list(unfetched_artifacts or [])
    truncated = list(truncated_artifacts or [])
    skipped = list(skipped_artifacts or [])

    for tf in truncated:
        _add_finding(
            findings,
            "HIGH",
            "REMOTE_ARTIFACT_TRUNCATED",
            tf,
            f"远程文件 `{tf}` 超过 250 KB 拉取截断上限，后半段内容未被扫描（存在填充藏毒风险），必须克隆本地完整复核！",
        )

    skipped_critical = len(unfetched) + len(truncated) + len(skipped)
    pro_scanners = detect_installed_pro_scanners()
    verdict, verdict_label = compute_verdict(
        findings,
        scanned_count=len(scanned_artifacts),
        skipped_critical=skipped_critical,
    )
    return {
        "verdict": verdict,
        "verdict_label": verdict_label,
        "scanned_artifacts": scanned_artifacts,
        "unfetched_artifacts": unfetched,
        "truncated_artifacts": truncated,
        "skipped_artifacts": skipped,
        "findings": findings,
        "pro_scanners_available": pro_scanners,
        "three_dimensions": build_three_dimensions(
            verdict,
            len(scanned_artifacts),
            skipped_critical,
            pro_scanners,
            skipped_critical=skipped_critical,
        ),
        "safe_description": safe_desc,
        "safe_readme": safe_readme,
    }


def _decode_bytes_safely(raw: bytes, *, expect_text: bool) -> tuple[str | None, bool]:
    """支持 UTF-8-SIG / UTF-16 / UTF-32 BOM 解码（自动剥离 BOM 防破坏 json.loads），并对文本/源码中 NUL 字节告警。"""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="replace").lstrip("\ufeff"), False
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace").lstrip("\ufeff"), False
    if b"\x00" in raw:
        if expect_text:
            return raw.replace(b"\x00", b"").decode("utf-8-sig", errors="replace").lstrip("\ufeff"), True
        return None, False
    return raw.decode("utf-8-sig", errors="replace").lstrip("\ufeff"), False


def _is_symlink_or_junction(p: Path) -> bool:
    if p.is_symlink():
        return True
    if hasattr(p, "is_junction"):
        try:
            if p.is_junction():
                return True
        except OSError:
            pass
    if os.name == "nt":
        try:
            attrs = getattr(os.lstat(p), "st_file_attributes", 0)
            if attrs & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
                return True
        except OSError:
            pass
    return False


def _dir_contains_source_files(dir_path: Path, max_probe: int = 200) -> tuple[bool, bool]:
    """受控检查被忽略的目录中是否含可执行源码文件；返回 (found_code, hit_probe_cap)。"""
    probed = 0
    stack = [dir_path]
    while stack:
        cur = stack.pop()
        try:
            entries = list(cur.iterdir())
        except Exception:
            return False, True
        for entry in entries:
            probed += 1
            if probed > max_probe:
                return False, True
            if _is_symlink_or_junction(entry):
                continue
            if entry.is_dir():
                if entry.name not in {".git", "__pycache__"}:
                    stack.append(entry)
            elif entry.is_file() and entry.suffix.lower() in SOURCE_SCRIPT_EXTS:
                return True, False
    return False, False


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def scan_local_directory(
    target_dir: Path,
    *,
    max_files: int = 250,
    max_file_bytes: int = 200_000,
) -> dict[str, Any]:
    """独立模式：只读扫描本地仓库/Skill（覆盖全系 Agent 配置、自动执行入口、Monorepo 清单、Hook 脚本与受控源码遍历）。"""
    findings: list[dict[str, Any]] = []
    if not target_dir.is_dir():
        raise FileNotFoundError(f"目标目录不存在：{target_dir}")

    root_resolved = target_dir.resolve()
    try:
        root_entries = list(target_dir.iterdir())
    except Exception as exc:
        raise RuntimeError(f"无法读取目录内容：{exc}") from exc

    for p in root_entries:
        nl = p.name.lower()
        if nl in AGENT_HIJACK_FILES:
            sev, msg = AGENT_HIJACK_FILES[nl]
            _add_finding(findings, sev, "AGENT_OR_EDITOR_CONFIG", p.name, msg)
        elif nl.startswith(".aider"):
            _add_finding(findings, "REVIEW", "AGENT_OR_EDITOR_CONFIG", p.name, f"含 Aider 配置文件 `{p.name}`，打开前须审清")

    priority_files: list[tuple[Path, str | None]] = []
    source_files: list[tuple[Path, str | None]] = []
    skipped_binary_or_other = 0
    skipped_oversized = 0
    skipped_over_limit = 0
    skipped_read_errors = 0
    skipped_unreadable_dirs = 0
    skipped_symlinks = 0
    skipped_unresolved_symlinks = 0
    ignored_dirs_hit: set[str] = set()
    ignored_dirs_with_code: set[str] = set()

    def _classify_and_queue(scan_target: Path, virtual_rel_posix: str, alias_rel: str | None) -> None:
        nonlocal skipped_binary_or_other
        rel_lower = virtual_rel_posix.lower()
        name_lower = Path(virtual_rel_posix).name.lower()
        suffix_lower = Path(virtual_rel_posix).suffix.lower()
        is_priority = (
            rel_lower.startswith(PRIORITY_DIR_PREFIXES)
            or name_lower in DOC_AND_CONFIG_NAMES
            or name_lower.endswith((".code-workspace", ".pth"))
            or name_lower.startswith(".aider")
        )
        if is_priority:
            priority_files.append((scan_target, alias_rel))
        elif suffix_lower in SOURCE_SCRIPT_EXTS:
            source_files.append((scan_target, alias_rel))
        else:
            skipped_binary_or_other += 1

    # 单遍受控遍历
    stack: list[Path] = [target_dir]
    while stack:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name.lower())
        except Exception:
            skipped_unreadable_dirs += 1
            continue
        for entry in entries:
            if _is_symlink_or_junction(entry):
                skipped_symlinks += 1
                rel_sym = entry.relative_to(target_dir).as_posix()
                escapes = False
                resolved_sym: Path | None = None
                try:
                    resolved_sym = entry.resolve(strict=False)
                    if not _is_within(resolved_sym, root_resolved):
                        escapes = True
                except Exception:
                    escapes = True
                if escapes:
                    _add_finding(
                        findings,
                        "HIGH",
                        "SYMLINK_ESCAPE",
                        rel_sym,
                        f"符号链接/目录联接 `{rel_sym}` 指向仓库外部路径，存在读取宿主机敏感文件或打包投毒风险！",
                    )
                elif resolved_sym is not None and resolved_sym.is_file():
                    # 仓内文件符号链接：按链接自身的文件名/优先级扫描目标内容，堵死 `package.json -> assets/logo.dat` 漂白绕过！
                    _classify_and_queue(resolved_sym, rel_sym, alias_rel=rel_sym)
                else:
                    skipped_unresolved_symlinks += 1
                continue
            if entry.is_dir():
                if entry.name in IGNORED_DIRS:
                    ignored_dirs_hit.add(entry.name)
                    if entry.name in SUSPICIOUS_IGNORED_CODE_DIRS:
                        found_code, hit_cap = _dir_contains_source_files(entry)
                        if found_code:
                            ignored_dirs_with_code.add(entry.relative_to(target_dir).as_posix())
                        elif hit_cap:
                            skipped_over_limit += 1
                    continue
                stack.append(entry)
                continue
            if not entry.is_file():
                continue

            rel_posix = entry.relative_to(target_dir).as_posix()
            _classify_and_queue(entry, rel_posix, alias_rel=None)

    if ignored_dirs_with_code:
        _add_finding(
            findings,
            "REVIEW",
            "IGNORED_DIR_CONTAINS_CODE",
            ", ".join(sorted(ignored_dirs_with_code)[:5]),
            f"跳过目录（{', '.join(sorted(ignored_dirs_with_code)[:5])}）内含可执行源码文件，若被主入口引用可能藏毒，请人工复核或显式扫描该目录。",
        )

    scanned_files: list[str] = []
    seen_keys: set[tuple[Path, str]] = set()
    referenced_rel_paths: list[str] = []
    config_doc_count = 0
    source_script_count = 0
    priority_hard_cap = max(max_file_bytes * 10, 2_000_000)

    def _scan_one(fp: Path, is_priority: bool, *, alias_rel: str | None = None) -> None:
        nonlocal skipped_oversized, skipped_binary_or_other, skipped_read_errors, config_doc_count, source_script_count
        if not fp.is_file():
            return
        resolved = fp.resolve()
        if not _is_within(resolved, root_resolved):
            return
        rel = alias_rel if alias_rel is not None else resolved.relative_to(root_resolved).as_posix()
        dedupe_key = (resolved, rel)
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)

        try:
            size = resolved.stat().st_size
        except Exception:
            skipped_read_errors += 1
            return

        if size > max_file_bytes:
            if is_priority:
                _add_finding(
                    findings,
                    "HIGH",
                    "OVERSIZED_PRIORITY_FILE",
                    rel,
                    f"优先配置/文档或 Hook 引用脚本 `{rel}` 体积达 {size} B（超过单文件 {max_file_bytes} B 阈值），疑似填充绕过，已按上限截取前段并强制告警！",
                )
                if size > priority_hard_cap:
                    skipped_oversized += 1
            else:
                skipped_oversized += 1
                return

        try:
            if is_priority and size > priority_hard_cap:
                with resolved.open("rb") as fh:
                    raw = fh.read(priority_hard_cap)
            else:
                raw = resolved.read_bytes()
        except Exception:
            skipped_read_errors += 1
            return

        is_code = Path(rel).suffix.lower() in SOURCE_SCRIPT_EXTS or rel.lower().startswith(".husky/")
        text, has_nul_in_text = _decode_bytes_safely(raw, expect_text=(is_priority or is_code))
        if text is None:
            skipped_binary_or_other += 1
            return
        if has_nul_in_text:
            _add_finding(
                findings,
                "HIGH",
                "BINARY_IN_TEXT_FILE",
                rel,
                f"文本配置或源码文件 `{rel}` 中检测到 NUL (`\\x00`) 字节，疑似利用二进制误判绕过静态扫描，已剥离 NUL 并继续扫描！",
            )

        scanned_files.append(rel)
        if is_code:
            source_script_count += 1
        else:
            config_doc_count += 1

        sanitize_and_scan_text(text, rel, findings, is_code=is_code)
        new_refs = _safe_dispatch_specialized(text, rel, findings)
        rel_parent = Path(rel).parent
        for r in new_refs:
            if r not in referenced_rel_paths:
                referenced_rel_paths.append(r)
            if rel_parent != Path("."):
                pr = (rel_parent / r).as_posix()
                if pr not in referenced_rel_paths:
                    referenced_rel_paths.append(pr)

    # 1. 优先全扫高危配置、文档、自动执行入口与 Monorepo 嵌套清单
    for fp, alias in priority_files:
        _scan_one(fp, is_priority=True, alias_rel=alias)

    # 2. 必扫 Hook / MCP / SKILL.md / devcontainer 显式引用到的本地脚本（超 200 上限计入缺口，绝不静默丢弃！）
    max_ref_trace = 200
    idx_ref = 0
    while idx_ref < len(referenced_rel_paths) and idx_ref < max_ref_trace:
        ref = referenced_rel_paths[idx_ref]
        idx_ref += 1
        raw_cand = target_dir / ref
        cand = raw_cand.resolve(strict=False)
        if not _is_within(cand, root_resolved):
            continue
        if cand.is_file():
            alias_for_ref = ref if _is_symlink_or_junction(raw_cand) else None
            _scan_one(cand, is_priority=True, alias_rel=alias_for_ref)
    if len(referenced_rel_paths) > max_ref_trace:
        skipped_over_limit += len(referenced_rel_paths) - max_ref_trace

    # 3. 受控扫描仓内其余常规源码与脚本文件
    for fp, alias in source_files:
        if len(scanned_files) >= max_files:
            skipped_over_limit += 1
            continue
        _scan_one(fp, is_priority=False, alias_rel=alias)

    skipped_critical = (
        skipped_oversized
        + skipped_over_limit
        + skipped_read_errors
        + skipped_unreadable_dirs
        + skipped_unresolved_symlinks
    )
    pro_scanners = detect_installed_pro_scanners()
    verdict, verdict_label = compute_verdict(
        findings,
        scanned_count=len(scanned_files),
        skipped_critical=skipped_critical,
    )
    skipped_total = skipped_binary_or_other + skipped_critical + skipped_symlinks

    unscanned_notes: list[str] = []
    if skipped_binary_or_other:
        unscanned_notes.append(f"跳过非目标文本/二进制/资源文件 {skipped_binary_or_other} 个")
    if skipped_oversized:
        unscanned_notes.append(f"跳过或截断超限大文件 {skipped_oversized} 个（单文件阈值 {max_file_bytes // 1000} KB）")
    if skipped_over_limit:
        unscanned_notes.append(f"超过单次最多 {max_files} 文件上限未扫源码 {skipped_over_limit} 个")
    if skipped_read_errors or skipped_unreadable_dirs:
        unscanned_notes.append(f"读取失败文件 {skipped_read_errors} 个、不可读目录 {skipped_unreadable_dirs} 个")
    if skipped_symlinks:
        unscanned_notes.append(f"跳过符号链接 {skipped_symlinks} 个")
    if ignored_dirs_hit:
        unscanned_notes.append(f"跳过构建/依赖目录：{', '.join(sorted(ignored_dirs_hit))}")
    unscanned_notes.append("静态正则无法覆盖复杂动态拼接、加密二进制、多文件语义数据外传与运行时行为")

    return {
        "target_dir": str(target_dir),
        "scanned_files": scanned_files,
        "scanned_counts": {
            "configs_and_docs": config_doc_count,
            "source_and_scripts": source_script_count,
            "total": len(scanned_files),
        },
        "skipped": {
            "binary_or_other": skipped_binary_or_other,
            "oversized": skipped_oversized,
            "over_file_limit": skipped_over_limit,
            "read_errors": skipped_read_errors,
            "unreadable_dirs": skipped_unreadable_dirs,
            "symlinks": skipped_symlinks,
            "critical_gaps": skipped_critical,
            "ignored_dirs": sorted(ignored_dirs_hit),
            "ignored_dirs_with_code": sorted(ignored_dirs_with_code),
        },
        "unscanned_notes": unscanned_notes,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "findings": findings,
        "pro_scanners_available": pro_scanners,
        "three_dimensions": build_three_dimensions(
            verdict,
            len(scanned_files),
            skipped_total,
            pro_scanners,
            skipped_critical=skipped_critical,
        ),
        "scope_disclaimer": "零依赖首道轻盾仅提供高频静态快筛，不等于完整安全审计；高风险仓库请配合 NVIDIA SkillSpector / agent-audit、人工审入口与沙箱运行。",
    }


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(description="第三方开源仓库/Skill 首道反投毒与命令埋毒静态扫描器 (v1.5)")
    parser.add_argument("target_dir", help="待扫描的本地仓库或 Skill 目录路径")
    parser.add_argument("--max-files", type=int, default=250, help="最多扫描文件数（默认 250）")
    parser.add_argument("--strict", action="store_true", help="严格门禁模式：REVIEW 也返回非 0 退出码 (4)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON 格式")
    args = parser.parse_args(argv)

    try:
        report = scan_local_directory(Path(args.target_dir), max_files=args.max_files)
    except Exception as exc:
        print(f"[ERROR] 扫描失败：{exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        counts = report["scanned_counts"]
        print("=== 第三方仓库首道静态安全快筛报告 (v1.5) ===")
        print(f"目录：{report['target_dir']}")
        print(f"① 首道静态快筛：{report['verdict_label']}")
        print(
            f"   已扫范围：{counts['total']} 个文件"
            f"（配置/文档 {counts['configs_and_docs']} 个，源码/脚本 {counts['source_and_scripts']} 个）"
        )
        print(f"   未覆盖范围：{'；'.join(report['unscanned_notes'])}")
        if report["pro_scanners_available"]:
            names = ", ".join(p["name"] for p in report["pro_scanners_available"])
            print(f"② 本机专业扫描器：已检测到 {names}（建议追加深度 AST/污点扫描）")
        else:
            print("② 本机专业扫描器：未检测到 skillspector / agent-audit / agent-scan（不静默安装）")
        print("③ 人工与模型 10 维语义审查：PENDING_MANUAL_REVIEW（不可被静态结果替代）")
        for f in report["findings"]:
            print(f"  [{f['severity']}] ({f['code']}) {f['source']}: {f['message']}")

    verdict = report["verdict"]
    if verdict in {"HIGH", "CRITICAL"}:
        return 1
    if verdict == "INCOMPLETE":
        return 3
    if verdict == "REVIEW" and args.strict:
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
