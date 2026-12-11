<p align="center">
  <img src="assets/icon-repo-xray.png" width="120" alt="Repo X-Ray Icon" />
</p>

<h1 align="center">Repo X-Ray · GitHub找轮子X光 (v2.0.0)</h1>

<p align="center">
  <strong>给 AI 编程助手的「找轮子 · 比轮子 · 算微闭包拆件」强顺序双技能套件——免 Token 3 次 REST 算清搬走某功能要抄哪几个文件、共多少行、带走哪些外部包，克隆前强制交棒独立排雷盾 <code>repo-shield</code>。</strong>
</p>

<p align="center">
  <a href="https://github.com/wxwaijh/repo-xray/actions/workflows/ci.yml"><img src="https://github.com/wxwaijh/repo-xray/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%E2%80%933.13%20Stdlib%20Only-green.svg" alt="Python 3.10-3.13 Stdlib Only" />
  <img src="https://img.shields.io/badge/Dependencies-Zero%20(Dual%20AST%20SBOM)-brightgreen.svg" alt="Zero Dependencies (Dual AST SBOM)" />
  <img src="https://img.shields.io/badge/Skills-repo--xray%20%E2%86%92%20repo--shield-orange.svg" alt="Dual Skill Suite" />
</p>

<p align="center">
  <a href="README_EN.md">English README</a> ·
  <a href="#30-秒眼见为实多仓对比--全仓微闭包拆件蓝图">30 秒实测效果</a> ·
  <a href="#v20-同仓双技能强顺序架构repo-xray--repo-shield">双技能架构</a> ·
  <a href="#第-2-棒-repo-shield-六大名仓实测与回归集">排雷盾实测</a> ·
  <a href="#一分钟安装双独立-zip--双-ast-sbom">一分钟安装</a> ·
  <a href="AGENTS.md">AGENTS.md</a>
</p>

---

## 30 秒眼见为实：多仓对比 + 全仓微闭包拆件蓝图

零 `pip install`、零第三方依赖、零运行时 `subprocess`、免 `GITHUB_TOKEN` 开箱即跑：

### 1. 精准拆件 (`extract`)：直接算清“搬走某功能只需抄哪几个文件、共多少行”

```bash
python skills/repo-xray/scripts/scout_github.py extract pallets/click --entry src/click/formatting.py
```

真实终端输出（**仅消耗 3 次 REST API** + 8 次 `raw.githubusercontent.com` 零配额直拉，按 40 位 Commit SHA 锁版）：

```text
# 最小可剥离微闭包拆件蓝图：pallets/click
- 锁版锚点：已锁版 Commit `656c391b60c9`（全链路目录树与源码按此 40 位 SHA 拉取）
- 协议与署名义务：`BSD-3-Clause` — 🟢 商用友好（拆件复用须在 NOTICE/README 保留上游声明）
- 测绘状态：🔵 选型与拆件测绘完成（未执行深度安全审计；克隆/安装/拷码前请先交第 2 棒 repo-shield）

## 1. 微闭包总评（入口：`src/click/formatting.py`）
- 启发式结论：🟡 中型可拆模块组（共 5 文件 / 1327 行，外部包 1 项；启发式静态解析）
- 连带外部包：`typing_extensions`

## 2. 精确拷走文件清单（按 BFS 依赖层级排序）
| # | 仓内路径                    | 行数 | 仓内依赖                                                        | 外部包            |
| 1 | `src/click/formatting.py`   | 329  | `src/click/_base_utils.py`, `src/click/_compat.py`, `src/click/_textwrap.py` | —                 |
| 2 | `src/click/_base_utils.py`  | 14   | —                                                               | —                 |
| 3 | `src/click/_compat.py`      | 590  | `src/click/_winconsole.py`                                      | —                 |
| 4 | `src/click/_textwrap.py`    | 102  | `src/click/_compat.py`                                          | —                 |
| 5 | `src/click/_winconsole.py`  | 292  | `src/click/_compat.py`                                          | `typing_extensions` |

- 仓内客观配置线索：含 .devcontainer/（打开前交 repo-shield 核查）
- API 分流统计：REST API 3 次 ｜ raw.githubusercontent.com 静态直拉 8 次（0 REST 配额）
```

### 2. 多仓横向对比 (`compare`)：一眼看穿谁是单文件可直拆、谁是高耦合巨轮

```bash
python skills/repo-xray/scripts/scout_github.py compare VII-Cae/hyalite--liquid-glass expressjs/express
```

真实终端输出节选：

```text
| 仓库 (锁版 SHA)                  | Stars / 维护态 | 开源协议 | 仓体积 / 根依赖 | 入口最小可剥离微闭包                       |
| VII-Cae/hyalite--liquid-glass   | ⭐ 287 / 常规  | MIT     | 3550 KB / 0 项  | 🟢 单文件 `hyalite.js` (1文件/809行, 外包0) |
| expressjs/express               | ⭐ 69781 / 活跃| MIT     | 10064 KB / 28项 | 🔴 高耦合 `index.js` (7文件/2776行, 外包28) |

- 🧩 最轻可拆件候选：`VII-Cae/hyalite--liquid-glass` — 🟢 单文件 `hyalite.js` (1文件/809行, 外包0)
- 🛡️ 强顺序第 2 棒闸门：拍板克隆/引入前，先按锁版 SHA 浅克隆并移交独立技能 `repo-shield` 排雷盖章！
```

### 3. 克隆后第 2 棒安检 (`repo-shield`)：打开编辑器或装包前先排雷

```bash
python skills/repo-shield/scripts/repo_safety.py /path/to/cloned-repo
```

---

## v2.0 同仓双技能强顺序架构：`repo-xray` → `repo-shield`

v2.0.0 彻底解决「找轮子工具越写越像重型杀毒引擎」的定位撕裂——在同一仓库下拆分为**两个完全自包含、可各自独立安装、又严格强顺序衔接的 Agent Skill**：

```mermaid
flowchart LR
    Q["一句话需求 / 1~4 个 GitHub 链接"] --> X["第 1 棒 · skills/repo-xray/<br/>GitHub找轮子X光 (纯标准库)"]
    X --> X1["search · 英文转译宽筛<br/>compare · 2~4 仓横向对比<br/>inspect · 3 REST 锁版 X 光<br/>extract · 全仓微闭包拆件蓝图"]
    X1 --> G["xray_guard.py 最小自保壳<br/>12位随机 Nonce 围栏防 README 注入"]
    G --> H{"拍板克隆 / 装包 / 拷码？<br/>锁定 40 位 Commit SHA"}
    H -->|先过闸门| S["第 2 棒 · skills/repo-shield/<br/>开源仓排雷盾 (独立可用)"]
    S --> S1["repo_safety.py · 静态排雷<br/>只读探测本机 Pro AST 引擎<br/>10 维人工/模型语义清单"]
    S1 --> V["准入盖章<br/>APPROVE / CAUTION / REJECT"]
```

| 维度 | 🔎 第 1 棒：`skills/repo-xray/`（`GitHub找轮子X光`） | 🛡️ 第 2 棒：`skills/repo-shield/`（`开源仓排雷盾`） |
| :--- | :--- | :--- |
| **核心使命** | **找轮子 · 比轮子 · 扒骨架 · 算微闭包拆件** | **克隆后静态排雷 · 配置暗桩体检 · 三维度准入盖章** |
| **核心能力** | `search` 宽筛（保护高星老库、降权保留小众完结库）、`compare` 2~4 仓矩阵、`inspect` 3 REST 锁版透视、`extract` 全仓微闭包（解析 Python 根/`src` 布局与空/非空父包 `__init__.py`、`tsconfig.json` `paths`、嵌套 `package.json` `#imports`、诚实处理 `SyntaxError`/NUL→`UNKNOWN`）+ 私有缓存自动 FIFO 回收 | 覆盖 `.claude`/`.mcp`/`.vscode`/`.devcontainer`/`.husky`（含 Husky v8 校准）/`package.json`（含 `pre/post` 隐式链）/`setup.py` AST/`pyproject.toml`/`Makefile`/`Justfile`/`.gitmodules`/`.svg` 实体膨胀与外部 DTD、UTF-16/NUL/变体选择符与跨行注入；v2.0 新增 `--expect-sha` 仅限本地 `.git/` 辅助核验、`--exclude-dir` 防降级约束与仓内软链黑洞阻断 |
| **安全边界** | 内置最小自保壳 `xray_guard.py`（所有外部自由文本、Release Tag、目录、缺口明细与微闭包表全入 12 位随机 Nonce 围栏，命令示例 `shlex.quote` 强白名单），**绝不亮安全绿灯**，文末强制交棒 `repo-shield` | 宁报 `INCOMPLETE [HIGH_RISK/LOW_RISK]` 绝不假绿灯；只读 `shutil.which` 探测本机 `SkillSpector`/`agent-audit`/`agent-scan`，输出三维度安检单 |
| **独立产物** | `repo-xray-workbuddy.zip`（7 文件）+ `repo-xray.cdx.json`（AST 实测 0 第三方依赖） | `repo-shield-workbuddy.zip`（5 文件）+ `repo-shield.cdx.json`（AST 实测 0 第三方依赖） |

---

## 第 2 棒 `repo-shield` 六大名仓实测与回归集

### 六大真实著名开源仓“打野”校准结果

| 真实著名仓库 | `repo-shield` 实测结果 | 校准说明（诚实边界） |
| :--- | :---: | :--- |
| **`expressjs/express`** | **`🟢 NO_MATCH_IN_SCOPE`**（151 文件，exit 0） | 零误报 |
| **`psf/requests`** | **`🟢 NO_MATCH_IN_SCOPE`**（61 文件，exit 0） | ≤2 MB SVG 完整纯文本扫描（拦截 `<script>` / 隐藏提示词 / `<!ENTITY`），消除大 Logo 假 `INCOMPLETE` |
| **`anthropics/skills`** | **`🟢 NO_MATCH_IN_SCOPE`**（114 文件，exit 0） | 仅统计磁盘真实存在的引用脚本，消除幽灵未扫文件 |
| **`pallets/flask`** | **`🟡 REVIEW`**（105 文件，exit 0） | 常规 `.devcontainer` 钩子降为 `REVIEW` 并已二跳深扫 `.sh` 源码 |
| **`pallets/click`** | **`🟡 REVIEW`**（115 文件，exit 0） | Python `tokenize` + AST 区分测试纯字符串样例（v2.0 留痕 `REVIEW TEST_STRING_SHELL_SAMPLE` 而非静默吞掉）；真 `os.system` / `conftest.py` 必报 `CRITICAL` |
| **`axios/axios`** | **`🟠 HIGH`**（250 文件，exit 1） | 扫描 `lib/env/`；常规 `husky`/`commitlint` 降为 `REVIEW`；诚实保留 `docs/package.json` 的 `postinstall: patch-package` 高危供应链提醒 |

### 自建离线对抗回归集（40/40 PASS，非独立第三方基准）

```bash
python -B tools/run_security_eval.py
```

> **诚实声明**：本评测集是作者自建的离线对抗回归样本集（用于防止已修复绕过手法回退），**不是独立第三方安全基准**。

| 自建回归维度 | 样本数 | v2.0.0 结果 | 核心覆盖 |
| :--- | :---: | :---: | :--- |
| **自建恶意回归样本** | 28 | **28/28 PASS** | `main.py` 下载执行、`.claude/settings.json` hooks/`env`/`apiKeyHelper`、跨行/Unicode Tag/变体选择符/全角/HTML 注释注入、UTF-16 BOM、JS NUL+`fetch/eval`、Base64→`exec`、Monorepo `postinstall` 与**`npm run build` 隐式 `prebuild` 链**、`.mcp.json` 远程 URL/`env`、JSONC `folderOpen`、`.devcontainer`/`.husky`、`don't worry` 绕过、`binding.gyp`、`setup.py` AST `cmdclass`/`os.spawnlp`/语法混淆、`.gitmodules ext::`、`SVG <script>` + 零字号隐写 + `<!ENTITY`/外部 `SYSTEM` DTD、`Justfile` 反引号、恶意测试文件 `os.system`/`asyncio.create_subprocess_shell`/`__builtins__['exec']` |
| **自建良性回归样本（高危误报）** | 7 | **0/7 误报** | MCP `npx -y` 锁版提醒（`REVIEW`）、正常 Skill 安装命令、否定式隐私声明、常规 Python 源码、常规 `prepare: husky`/`commitlint`/`.pre-commit`/`devcontainer`（`REVIEW`）、测试纯字符串样例（`REVIEW` 留痕不误报 `CRITICAL`）、大量示例命令 + lock/d.ts 噪音过滤 |
| **覆盖与解析诚实校准** | 5 | **5/5 PASS** | 0 文件目录（`INCOMPLETE HIGH_RISK`）、超 250 文件截断（`INCOMPLETE LOW_RISK`）、超 200 KB 文件跳过（`INCOMPLETE`）、`setup.py SyntaxError`（`HIGH SETUP_PY_PARSE_FAILED`，退出码 1）、`--exclude-dir` 排除含源码或配置文件目录（`USER_EXCLUDED_DIR` + `INCOMPLETE LOW_RISK`，绝不亮绿灯） |

---

## 一分钟安装（双独立 ZIP + 双 AST SBOM）

### 方式 A：腾讯 WorkBuddy（一键导入 ZIP，按需单装或双装）
从本仓库 [Releases](../../releases) 下载对应 ZIP 直接导入（根目录直见 `SKILL.md`）：
- `repo-xray-workbuddy.zip`：**GitHub找轮子X光**（第 1 棒：宽筛 / 对比 / 透视 / 微闭包拆件）
- `repo-shield-workbuddy.zip`：**开源仓排雷盾**（第 2 棒：独立本地安全排雷与三维度盖章）

### 方式 B：Claude Code / Codex / OpenClaw / Alma

```bash
# 双技能一起装（推荐强顺序组合）
cp -r skills/repo-xray skills/repo-shield ~/.claude/skills/
# 或遵循 Agent Skills 通用规范
cp -r skills/repo-xray skills/repo-shield ~/.agents/skills/
```

### 供应链自证与本地全套离线门禁

每次 Release（CI/Release 全量 Action 锁死 40 位 Commit SHA，只读 `build` 与无检出 `publish` 双 Job 隔离）均附带双 ZIP、两份 AST 实测 **CycloneDX 1.5 SBOM**（`repo-xray.cdx.json` + `repo-shield.cdx.json`，实测 0 第三方依赖、0 运行时 `subprocess`）、`SHA256SUMS.txt` 与 **GitHub Artifact Attestation**：

```bash
gh attestation verify repo-xray-workbuddy.zip -R wxwaijh/repo-xray \
  --signer-workflow wxwaijh/repo-xray/.github/workflows/release.yml \
  --source-ref refs/tags/v2.0.0

gh attestation verify repo-shield-workbuddy.zip -R wxwaijh/repo-xray \
  --signer-workflow wxwaijh/repo-xray/.github/workflows/release.yml \
  --source-ref refs/tags/v2.0.0
```

本地一键全量验收：

```bash
python -B -m unittest discover -s tests -v
python -B tools/run_security_eval.py
python -B tools/build_workbuddy_zips.py --out-dir dist
python -B tools/validate_skill.py skills/repo-xray --zip dist/repo-xray-workbuddy.zip
python -B tools/validate_skill.py skills/repo-shield --zip dist/repo-shield-workbuddy.zip
python -B tools/generate_sbom.py --zip dist/repo-xray-workbuddy.zip --skill-dir skills/repo-xray --out dist/repo-xray.cdx.json
python -B tools/generate_sbom.py --zip dist/repo-shield-workbuddy.zip --skill-dir skills/repo-shield --out dist/repo-shield.cdx.json
python -B skills/repo-shield/scripts/repo_safety.py skills/repo-xray --strict
python -B skills/repo-shield/scripts/repo_safety.py skills/repo-shield --strict
```

---

## 抄了就能用：3 句自然语言触发口令

1. > “帮我去 GitHub 找找有没有纯前端交互式物理模拟的开源轮子，横向对比前 3 个的可拆性和依赖重量再推荐。”
2. > “我想复刻这个 GitHub 仓库的核心功能，帮我用 `repo-xray` 算出最小可剥离微闭包：要抄哪几个文件、共多少行、带走哪些外部依赖。”
3. > “我已按锁定 SHA 把候选仓浅克隆到本地了，帮我用 `repo-shield` 跑一遍排雷安检并按 10 维清单盖章。”

---

## 安全边界与已知盲区（诚实声明）

1. **`repo-xray` 完成测绘 ≠ 安全放行**：`repo-xray` 只做选型、横向对比与启发式微闭包拆件测绘；`xray_guard.py` 仅防外部文档提示词反杀，克隆/装包/拷码前必过第 2 棒 `repo-shield` 与人工审码。
2. **`repo-shield` `NO_MATCH_IN_SCOPE` ≠ 绝对安全**：静态快筛无法覆盖跨文件动态拼装命令、编译后二进制/加密载荷或借正规 SDK 的纯语义外传，需配合本机专业 AST 引擎与 10 维清单/沙箱试跑。
3. **启发式微闭包边界**：静态导入图无法穷尽运行期动态加载（如反射/插件注册表），遇动态导入或 `SyntaxError` 时一律如实标注 `PARTIAL` / `UNKNOWN`。
4. **只读最小网络权限与私有 FIFO 缓存**：仅向 `api.github.com` 与 `raw.githubusercontent.com` 发只读 HTTPS GET（跨主机重定向剥离 `Authorization` 头，只要携带 `GITHUB_TOKEN` 一律全面禁用磁盘缓存，匿名模式每用户私有 `0700` 缓存自动按 200 文件 / 15 MB / 24h FIFO 清理），零遥测、不上传任何本地文件。

---

## 致谢与协议

安全审查理念深受 [`NVIDIA/SkillSpector`](https://github.com/NVIDIA/SkillSpector)、[`HeadyZhang/agent-audit`](https://github.com/HeadyZhang/agent-audit) 与 [`snyk/agent-scan`](https://github.com/snyk/agent-scan) 启发。提交 PR 前请先阅读 [AGENTS.md](AGENTS.md)。

MIT License © 2026 [wxwaijh](https://github.com/wxwaijh)
