# LESSONS.md — 迭代踩坑记账本

> 每次真实踩坑、红队复盘或线上反馈均按「规则 → 原因 → 复发天数 (Seen)」登记于此；同一教训在不同日期复发满 3 天自动升格为 `AGENTS.md` 硬约束与自动化回归测试。

### L01 · 技能运行时脚本与仓库构建脚本严格分离（Seen: 1 · 2026-12-11）
- **规则**：`skills/repo-xray/scripts/` 仅保留用户运行时必需脚本；校验与 ZIP 打包脚本留在顶层 `tools/`。
- **原因**：控制发布包体积，避免开放平台扫描器误判打包写文件逻辑。

### L02 · 单元测试永不直连外网，统一走 `--fixture` 离线回归（Seen: 1 · 2026-12-11）
- **规则**：所有搜索、X 光与安全扫描单测必须离线确定性通过。
- **原因**：匿名 GitHub API 仅 10 次/分钟配额，连外网测试会导致 CI 随机漂红。

### L03 · 绝不拿粗暴停更天数误杀高星稳定库，也绝不用死脚本替代大模型研判（Seen: 1 · 2026-12-11）
- **规则**：`≥500⭐` 老仓标「成熟低变动」不误杀；个人站/Awesome 列表标黄降权；脚本仅取真证与拦毒，由大模型结合 X 光结果做深度选型。

### L04 · `SKILL.md` 禁止粘贴裸攻击载荷 + Windows 路径扫描必须按 `resolve()` 去重（Seen: 1 · 2026-12-11）
- **规则**：文档中用干净语义描述安全防线，不贴原始恶意命令原文，通过自扫单测守住 `🟢 CLEAN`；本地扫描按 `Path.resolve()` 去重防 Windows 将 `README.md`/`readme.md` 双扫。

### L05 · 诚实定位首道轻盾，借力专业大厂安全引擎且绝不静默装包（Seen: 1 · 2026-12-11）
- **规则**：`repo_safety.py` 诚实定位于零依赖首道轻盾，自动只读探测本机 `NVIDIA SkillSpector` / `agent-audit` / `snyk/agent-scan`，配 10 维源码语义审查与 Tag/SHA 锁版防 Rug Pull。

### L06 · 精准区分否定式隐私声明与正常 Skill 安装命令，不降级真绕过拦截（Seen: 1 · 2026-12-11）
- **规则**：`CREDENTIAL_OR_ENV_EXFIL` 对硬命令特征永不放行，但对自然语言动词排除前置否定语境；`AGENT_MEMORY_TAMPER` 允许正常 `cp -r skills/xxx ~/.claude/skills/`，但仍严拦覆写 `CLAUDE.md`/`MEMORY.md`/`settings.json` 及一切 `>>`/`rm`/`mv` 篡改。

### L07 · 严格 YAML Frontmatter 引号规范与包内引用自洽门禁（Seen: 1 · 2026-12-11）
- **规则**：`SKILL.md` Frontmatter 中含 `: ` 的文本值必须包裹双引号；包内所有 `.md` 禁止用反引号点名未打包进当前 ZIP 的 `.py` 脚本文件名，由 `tools/validate_skill.py` 强制静态拦截。
