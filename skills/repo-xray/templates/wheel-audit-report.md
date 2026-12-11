# 开源轮子验货单（`repo-xray` v1.6 交付模板）

> 原则：安全判断拆分**三维度独立呈报**，绝不拿静态扫描未命中或远程 `PARTIAL_REMOTE` 代替完整安全审计；结论**仅对实际扫描的 40 位 Commit SHA 有效**，Release Tag 与已扫 Commit 不一致时必须分开标注。

## 1. 检索范围与关键词转译
- **原始需求 / 痛点**：<一句话>
- **英文工程检索词**：`query_1`、`query_2`、`query_3`
- **数据来源**：`scout_github.py search` + `inspect`（附 REST API 分流/缓存情况）

## 2. 候选轮子 X 光横向对比（保留 2~5 个）

| 候选仓库 | 已扫 Commit SHA（与 Release 一致性） | Stars / 维护态 | 协议商用评估 | 依赖重量与入口可拆性（Monorepo / 耦合度） | 首道静态快筛 | 推荐吃法 |
| :--- | :---: | :---: | :--- | :--- | :---: | :--- |
| `[owner/repo]` | `<12位SHA> (Tag一致: 是/否/按需)` | `⭐ / 活跃` | `MIT`（🟢 友好） | 零运行时依赖 / 入口 `index.js` 单文件零耦合 | `🔵 PARTIAL_REMOTE` / `🟢 NO_MATCH_IN_SCOPE` | 整包复用 / 拆件 / 扒骨架 / 拒用 |

## 3. 拟引入仓「三维度独立安全核查」

1. **① 首道静态快筛（`repo_safety.py`）**：
   - 状态：`NO_MATCH_IN_SCOPE` / `PARTIAL_REMOTE` / `REVIEW` / `HIGH` / `CRITICAL` / `INCOMPLETE [HIGH_RISK|LOW_RISK]`
   - 已扫范围：`<N 个文件（配置/文档 X 个，源码/脚本 Y 个）>`
   - 未覆盖范围：`<跳过的非执行噪音/二进制/超大文件/上限外文件/未拉取源码数 + 静态正则盲区>`
2. **② 本机专业 AST / 污点引擎**：
   - 状态：`DETECTED_READY（已跑 NVIDIA SkillSpector / agent-audit / snyk agent-scan）` ｜ `NOT_INSTALLED（本机未安装，不静默安装）`
3. **③ 人工与模型 10 维语义审查清单**（依赖模型与人工实际阅读入口源码，未审部分须诚实标出）：
   - [ ] 入口与核心源码行为与简介一致，无越权访问密钥、主目录或 Agent 记忆/配置
   - [ ] 外发域名公开可解释、无隐蔽回传、无持久化自启/自改写
   - [ ] 若含 `.claude/settings*.json` / `.mcp.json` / `.vscode/` / `.devcontainer/` / `.husky/` / `package.json` 钩子 / `setup.py` / `.gitmodules` / `CLAUDE.md` / `AGENTS.md` / `GEMINI.md`，已逐行人工核查
   - [ ] 所有外部依赖与拉取命令均已锁定确切版本或 40 位 Commit SHA
   - **未审/待确认项**：<如实列出未逐行阅读的文件，建议陌生仓在沙箱试跑>

- **综合建议**：`[ ] APPROVE（建议引入）` ｜ `[ ] CAUTION（附限制条件/沙箱运行）` ｜ `[ ] REJECT（拒用）`

## 4. 落地吃法拍板（四选一）
- [ ] **整包直接用**：锁死已扫 Commit `<repo>@<40位SHA>`，理由：<一句话>
- [ ] **精准拆零件**：仅抽取 `<具体入口/核心文件>` 精剪复用（结合耦合度分析），并在 `NOTICE`/`README` 标注上游协议归属
- [ ] **只扒架构骨架**：借鉴目录分层 / 状态机 / 交互设计，代码按本平台原生重写
- [ ] **确无合适轮子或安全拒用，走自研**：说明淘汰理由与最小自研边界
