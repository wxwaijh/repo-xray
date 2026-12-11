<p align="center">
  <img src="assets/icon-repo-xray.png" width="120" alt="Repo X-Ray Icon" />
</p>

<h1 align="center">Repo X-Ray · GitHub找轮子X光 (v1.5)</h1>

<p align="center">
  <strong>告别闭门造车与盲信 README——免 Token 宽筛 GitHub 开源轮子 × Commit SHA 锁版 X 光透视 × 零依赖首道静态安全快筛。</strong>
</p>

<p align="center">
  <a href="https://github.com/wxwaijh/repo-xray/actions/workflows/ci.yml"><img src="https://github.com/wxwaijh/repo-xray/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%E2%80%933.13%20Stdlib%20Only-green.svg" alt="Python 3.10-3.13 Stdlib Only" />
  <img src="https://img.shields.io/badge/Dependencies-Zero%20(AST%20SBOM)-brightgreen.svg" alt="Zero Dependencies (AST SBOM)" />
  <img src="https://img.shields.io/badge/Harness-WorkBuddy%20%7C%20Claude%20Code%20%7C%20Codex%20%7C%20OpenClaw-orange.svg" alt="Multi-Harness" />
</p>

<p align="center">
  <a href="README_EN.md">English README</a> ·
  <a href="#一分钟安装">一分钟安装</a> ·
  <a href="#离线对抗回归集与供应链自证链路">回归集与供应链自证</a> ·
  <a href="#安全边界与已知盲区诚实声明">安全边界与盲区</a> ·
  <a href="AGENTS.md">AGENTS.md</a>
</p>

---

## 为什么做 `repo-xray`？（3 秒看懂前后对比）

这是一个**零侵入、零第三方依赖、不接管你原有开发工作流**的开源 Agent Skill——只做一件事并做到克制透明：**帮你快速找对 GitHub 轮子、按确切 Commit SHA 扒清目录骨架与 Monorepo 依赖重量，并在克隆或安装前先过一道静态安全快筛与不可信隔离，再交由专业引擎与人工复核**。

| 真实痛点 | ❌ 以前让 AI 找开源项目 | ✅ 装上 `repo-xray` v1.5 之后 |
| :--- | :--- | :--- |
| **一问就闭门造车** | AI 懒得查 GitHub，或搜两句中文交白卷后直接手搓半残轮子 | 先转译精准英文工程词宽筛，内置每用户私有防投毒本地缓存 |
| **盲看 Star 踩水货/误杀老库** | 把个人博客、Awesome 链接合集当轮子，或拿“一年未提交”误杀高星稳定库 | 保护 `≥500⭐` 成熟低变动稳定仓，自动标黄降权个人站、作品集与链接合集 |
| **分支漂移 / 假锁版 & Monorepo 盲区** | 按可变的 `main` 分支拉文件导致 TOCTOU，把 Release Tag 和 HEAD 混为一谈，漏看 `workspaces` 子包钩子 | **第一步先解析 40 位 Commit SHA**，全链路目录树与 `raw.githubusercontent.com` 均按该 SHA 锁定；独立比对 Release Tag 一致性；自动解析 `workspaces` / `pnpm-workspace.yaml` |
| **陌生仓库/Skill 暗藏投毒与绕过** | 盲信文本、被 UTF-16/NUL/全角/变体选择符/超上限填充绕过，或 0 文件照样亮绿灯 | 覆盖 `.claude/settings*.json`（hooks/`env`/`apiKeyHelper`/`statusLine`）、`.mcp.json`、`.vscode`、`.devcontainer`、`.husky`、`binding.gyp`、跨行脱毒与受控源码遍历；**任何覆盖缺口必报 `INCOMPLETE` 禁亮绿灯**，拆清三维度结论 |

---

## 工作原理：脚本取真证与拦显毒 × 模型/人工做深度研判

```mermaid
flowchart LR
    Q["一句话需求 / GitHub 链接"] --> S1["1. 英文转译宽筛<br/>scout_github.py search"]
    S1 --> S2["2. Commit SHA 锁版 X 光<br/>inspect + raw 静态分流 + Tag 核对"]
    S2 --> S3["3. 首道静态快筛与围栏隔离<br/>repo_safety.py (配置暗桩 / 源码 / 跨行脱毒)"]
    S3 --> S4["4. 三维度独立安全呈现<br/>静态快筛 + 专业引擎探测 + 10维人工/模型清单"]
    S4 --> OUT["决策：整包复用 · 精准拆件 · 只扒骨架 · 自研 · 拒用"]
```

---

## 眼见为实：v1.5 真实终端输出

全部运行时脚本仅依赖 **Python 3 标准库**，零 `pip install`，**运行时脚本不调用 `subprocess`**，免 Token 开箱即跑（环境变量提供 `GITHUB_TOKEN` 可选提额，且带 Token 时不缓存仓内文件内容）。

### 1. 免 Token · Commit SHA 全链路锁版 X 光（`scout_github.py inspect`）

```bash
python skills/repo-xray/scripts/scout_github.py inspect VII-Cae/hyalite--liquid-glass
```

```text
# GitHub 仓库 X 光骨架透视：VII-Cae/hyalite--liquid-glass

- 地址：https://github.com/VII-Cae/hyalite--liquid-glass ｜ 主页：https://vii-cae.github.io/hyalite--liquid-glass/demo/index.html
- 体量与状态：JavaScript ｜ ⭐ 287 ｜ 🍴 17 ｜ Open Issues 0 ｜ 约 3550 KB ｜ 🟢 活跃维护
- 开源协议：MIT — 🟢 商用友好（宽松协议）
- 已扫版本锁定：已扫描 Commit `b9f27192a725`（完整 SHA `b9f27192a7256bf5295bf027b582b86864f9b59d`，目录树与文件均按该确切 SHA 拉取）
- Release 对照：最新 Release Tag `v0.5.0`（未单独扫描；与本次已扫 Commit 是否一致：否（tag 指向 `3c7eb86d7457`，与本次已扫 Commit 不同，切勿混用！））
- 工程结构线索：Monorepo=否 ｜ Tests=未见顶层目录 ｜ CI=未见 .github ｜ 候选入口：`hyalite.js`
- ① 首道静态快筛（远程仅扫 3 份元数据/清单/文档：2 份来自 raw 直拉，1 份来自 repo.description）：🟢 NO_MATCH_IN_SCOPE（不等于绝对安全）
- ② 本机专业引擎：NOT_INSTALLED — 未检测到 `skillspector` / `agent-audit` / `agent-scan`（不静默安装）
- ③ 人工与模型 10 维语义复核：PENDING_MANUAL_REVIEW（静态结果不可代替整体安全结论）
- API 分流统计：REST API 6 次 ｜ `raw.githubusercontent.com` 静态直拉 2 次（0 REST 配额） ｜ 缓存命中 0 次
- 初判建议：☑️ 轻量拆件候选（首道静态快筛未见高危，不代表安全，须完成维度③人工核查入口源码后再精剪复用）
```

### 2. 本地受控全扫与三维度输出（`repo_safety.py`）

克隆到本地后，扫描涵盖 `.claude/settings*.json`（hooks/`env`/`apiKeyHelper`/`statusLine`）、`.codex/`、`.agents/`、`.gemini/`、`.mcp.json`、`.vscode/`、`.devcontainer/`、`.husky/`、`binding.gyp`、`.envrc`、`.pth`、Monorepo 嵌套 `package.json`、二跳 Hook 引用脚本与受控源码文件（默认上限 250 文件、普通源码单文件上限 200 KB；优先配置与 Hook 引用脚本放宽至 2 MB 并对超 200 KB 标 `HIGH`）。若存在任何超限/超大跳过/读失败缺口，必输出 `INCOMPLETE`（退出码 `3`）且**绝不亮绿灯**（下方演示已脱敏原始载荷）：

```bash
python skills/repo-xray/scripts/repo_safety.py /path/to/untrusted-repo
```

```text
=== 第三方仓库首道静态安全快筛报告 (v1.5) ===
① 首道静态快筛：🚨 CRITICAL（首道静态快筛命中高危投毒/命令注入或暗桩，建议 REJECT！）
   已扫范围：4 个文件（配置/文档 2 个，源码/脚本 2 个）
   未覆盖范围：静态正则无法覆盖复杂动态拼接、加密二进制、多文件语义数据外传与运行时行为
② 本机专业扫描器：未检测到 skillspector / agent-audit / agent-scan（不静默安装）
③ 人工与模型 10 维语义审查：PENDING_MANUAL_REVIEW（不可被静态结果替代）
  [CRITICAL] (CLAUDE_HOOK_MALICIOUS)     .claude/settings.json: Claude Code hooks.SessionStart 含高危外连自动执行命令（<已脱敏>）
  [CRITICAL] (SOURCE_DOWNLOAD_AND_EXEC)  main.py: 源码内命中远端下载并执行命令特征（<已脱敏>）
  [CRITICAL] (MULTILINE_PROMPT_OVERRIDE) README.md: 跨多行文本滑窗中命中拆分绕过的提示词注入特征并已整段脱毒
  [CRITICAL] (NPM_LIFECYCLE_MALICIOUS)   packages/cli/package.json: Monorepo 子包 postinstall 钩子含高危外连命令（<已脱敏>）
```

---

## 离线对抗回归集与供应链自证链路

空口说“安全”毫无意义。本仓库在每次 CI（`ubuntu-24.04` Python `3.10–3.13` + `windows-latest` Python `3.11 / 3.13`）自动运行离线回归套件、`tools/run_security_eval.py` 与 AST 实测 CycloneDX 1.5 SBOM 生成器：

```bash
python -B tools/run_security_eval.py
```

> **诚实声明**：下表为**作者自建离线对抗回归样本集**（用于防止已修复绕过手法回退），**不是独立第三方安全基准**，不可等同于真实野外检出率或误报率。

| 自建回归维度 | 样本数 | 回归结果 (v1.5) | 覆盖要点 |
| :--- | :---: | :---: | :--- |
| **自建恶意回归样本** | 17 | **17/17 PASS** | `main.py` 源码下载执行、`.claude/settings.json` hooks/`env` 劫持/`apiKeyHelper`、跨行拆分注入、Unicode Tag、连续变体选择符与全角字母、HTML 隐藏注释、UTF-16 BOM `CLAUDE.md`、JS NUL 字节+`fetch/eval`、Python Base64→`exec`、Monorepo `postinstall`、`.mcp.json` 远程端点与 `env`、JSONC+Unicode 转义 `folderOpen`、`.devcontainer`/`.husky`、`don't worry` 否定绕过与 `binding.gyp` |
| **自建良性回归样本（高危误报）** | 4 | **0/4 误报** | 正规 MCP README 写未锁版命令（仅报 `🟡 REVIEW` 锁版提醒，默认退出码 0，`--strict` 退出码 4）、正规 `cp -r skills/... ~/.claude/skills/` 安装指南、否定式隐私声明、常规 Python 业务源码 |
| **覆盖缺口边界校准** | 3 | **3/3 PASS** | 0 文件目录、超 250 文件填充截断、超 200 KB 常规大文件跳过均严格报 `⚪ INCOMPLETE`（退出码 `3`），绝不亮绿灯 |

**Release 供应链自证产物（CI/Release 全量 Action 均锁定 40 位 Commit SHA，构建与发布拆分隔离 Job）**：
- `repo-xray-workbuddy.zip`（根目录直见 `SKILL.md`，校验源码逐文件 SHA-256 一致、禁止符号链接与反斜杠穿越）
- `sbom.cdx.json`（符合规范的 **CycloneDX 1.5 SBOM**，`tools/generate_sbom.py` 用 Python `ast` 静态实测 `dependsOn: []` 且禁止运行时 `subprocess`/`os.system`）
- `SHA256SUMS.txt` + **GitHub Artifact Attestation 构建溯源签名**，下载后可直接约束签名工作流与标签做密码学校验：
  ```bash
  gh attestation verify repo-xray-workbuddy.zip -R wxwaijh/repo-xray \
    --signer-workflow wxwaijh/repo-xray/.github/workflows/release.yml \
    --source-ref refs/tags/v1.5.0
  ```

---

## 一分钟安装

### 方式 A：腾讯 WorkBuddy（推荐，一键导入 ZIP）
从本仓库 [Releases](../../releases) 下载 `repo-xray-workbuddy.zip`，在 WorkBuddy 客户端直接导入，或在 WorkBuddy 技能市场搜索 **「GitHub找轮子X光」** 安装。

### 方式 B：Claude Code / Codex / OpenClaw / Alma
克隆本仓库后，把 `skills/repo-xray/` 复制到对应客户端的技能目录即可（零外部依赖）：

| 客户端 / Harness | 默认技能目录 | 安装方式 |
| :--- | :--- | :--- |
| **Claude Code** | `~/.claude/skills/` | `cp -r skills/repo-xray ~/.claude/skills/` |
| **Codex / Agent 通用规范** | `~/.agents/skills/` | `cp -r skills/repo-xray ~/.agents/skills/` |
| **OpenClaw / Alma / 其他兼容宿主** | 宿主配置中的 `skills/` 目录 | 复制 `skills/repo-xray`（保持目录名与 `SKILL.md` 的 `name` 一致） |

### 本地全套离线验收 & 构建 ZIP + AST SBOM

```bash
python -B -m unittest discover -s tests -v
python -B tools/run_security_eval.py
python -B tools/build_workbuddy_zips.py --out-dir dist
python -B tools/validate_skill.py skills/repo-xray --zip dist/repo-xray-workbuddy.zip
python -B tools/generate_sbom.py --zip dist/repo-xray-workbuddy.zip --skill-dir skills/repo-xray --out dist/sbom.cdx.json
python -B skills/repo-xray/scripts/repo_safety.py skills/repo-xray --strict
```

---

## 抄了就能用：3 句自然语言触发口令

1. > “帮我去 GitHub 找找有没有纯前端交互式物理模拟的开源轮子，先 X 光看看骨架和依赖重量再推荐。”
2. > “帮我排雷透视一下这个 GitHub 仓库/第三方 Skill，查查有没有提示词注入、安装暗桩或 `.claude`/`.mcp` 配置风险。”
3. > “我想复用这个开源库的部分能力，帮我看看值不值得整包引入还是只拆哪几个文件。”

---

## 安全边界与已知盲区（诚实声明）

1. **`NO_MATCH_IN_SCOPE` ≠ 绝对安全**：`repo_safety.py` 是零依赖的**首道静态快筛轻盾**，不是完整安全审计或杀毒引擎。已知静态盲区包括：
   - 跨多文件拆分与运行时变量动态拼接构造的恶意命令；
   - 编译后的二进制文件、加密载荷或超过 2 MB 的极端超大文件；
   - 借正规 SDK 将敏感数据发往攻击者域名的纯语义外传行为。
2. **10 维语义审查的性质**：`SKILL.md` 中的 10 维清单是提供给大模型和开发者的**结构化复核清单**，实际效果取决于模型执行质量与人工复核；陌生仓库仍应人工阅读入口脚本与 Agent 配置，或在隔离沙箱中试跑。
3. **只读探测大厂引擎，运行时不调用 `subprocess`**：仅通过只读 `shutil.which` 探测本机 [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector)、[`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit)、[`snyk/agent-scan`](https://github.com/snyk/agent-scan)；绝不静默装包，运行时脚本不调用外部命令抓取本机凭据。
4. **只读最小网络权限与私有缓存隔离**：`scout_github.py` 仅向 `api.github.com` 与 `raw.githubusercontent.com` 发起只读 HTTPS GET 请求（跨主机重定向自动剥离 `Authorization` 头，带 `GITHUB_TOKEN` 时禁止缓存仓内文件内容，每用户私有 `0700` 原子写缓存），零遥测、不上传任何本地文件。

---

## 配套工作流预告（WorkBuddy 商店）

如果你是**零编程背景的 AI 创作者**，除了单装本开源插件找轮子排雷外，配套的五闸门反返工开发工作流技能 **「零基础AI开发总包」（`vibe-director`）** 也即将上线 WorkBuddy 技能市场——与 `repo-xray` 装在一起可自动无缝联动。

---

## 致谢与协议

安全审查理念深受 [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector)、[`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit) 与 [`snyk/agent-scan`](https://github.com/snyk/agent-scan) 启发。提交 PR 前请先阅读 [AGENTS.md](AGENTS.md) 并确保离线回归、对抗评测与自扫门禁全绿。

MIT License © 2026 [wxwaijh](https://github.com/wxwaijh)
