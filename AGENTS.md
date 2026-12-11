# AGENTS.md — `repo-xray` 协作宪法与社区 PR 处理守则

任何人类或 AI Agent 在本仓库修改代码、处理 Issue 或评审社区 PR 前，**必须先读本文件与 [LESSONS.md](LESSONS.md)**。

## 1. 核心架构红线（已拍板决策，严禁回退）

1. **零侵入单点定位**：`skills/repo-xray/`（`GitHub找轮子X光`）只负责 GitHub 宽筛、Commit SHA 锁版 X 光透视与首道静态安全快筛，**绝不接管或强绑用户的整体开发工作流**。
2. **运行时零第三方依赖 & 运行时不调用 `subprocess`**：`skills/repo-xray/scripts/` 仅允许使用 Python 3 标准库（由 `tools/generate_sbom.py` 的 AST 扫描强制门禁）；探测本机专业扫描器仅用只读 `shutil.which`；运行时脚本绝不调用 `subprocess`。
3. **只读最小网络权限与私有缓存隔离**：`scout_github.py` 仅向 `api.github.com` 与 `raw.githubusercontent.com` 发起只读 HTTPS GET 请求（跨主机重定向剥离 `Authorization` 头，带 `GITHUB_TOKEN` 禁缓存内容），缓存仅允许放在每用户私有目录且原子写入。
4. **全链路 SHA 锁版 & 宁报 `PARTIAL_REMOTE` / `INCOMPLETE` 绝不假亮绿灯**：严禁把静态扫描未命中宣称为“绝对安全”；远程存在未拉取源码必报 `PARTIAL_REMOTE`，扫描 0 文件、超限截断、超大跳过、读取/拉取失败均必报 `INCOMPLETE`（退出码 `3`，明确区分 `HIGH_RISK` 与 `LOW_RISK`）；`inspect` 必须先解析 40 位 Commit SHA 并全链路绑定，退出码严格对齐 `repo_safety.py`，且采用一次性随机 Nonce 围栏隔离不可信内容。
5. **模块化单文件体量纪律 + 离线单测 + 对抗回归 + 自扫零误报**：`skills/repo-xray/scripts/` 按职责拆分为内聚小模块（禁止堆回 2000 行巨石文件）；单元测试与对抗回归集永不连外网且含跨文件版本号一致性门禁；`skills/repo-xray/` 自扫（`--strict`）必为 `🟢 NO_MATCH_IN_SCOPE`，根文档 `README.md` / `README_EN.md` 不得触发 `HIGH`/`CRITICAL` 误报。
6. **WorkBuddy ZIP & Release 供应链铁律**：ZIP 根目录直见 `SKILL.md`、禁止符号链接与反斜杠路径穿越、逐文件与源码 SHA-256 一致；所有 GitHub Actions `uses:` 必须锁定 40 位 Commit SHA，Release 拆分为只读 `build` 与无检出 `publish` 双 Job 并附 GitHub Artifact Attestation 溯源签名。

## 2. 社区 PR 先查害再审功能（Look for Harm First）

在本地运行或合并任何外部 PR 前先扫 diff；命中以下任意一条**立刻急停交维护者人工审查**：
- 修改 `.github/workflows/`、发版脚本、权限声明、Action SHA 或密钥引用；
- 新增 `api.github.com` / `raw.githubusercontent.com` 以外的网络请求、外发上传或环境变量/凭据目录读取；
- 引入第三方依赖、符号链接、二进制/混淆块、动态执行（`eval`/`exec`/`subprocess`）或静默安装命令；
- 回退第 1 节已拍板的架构红线。

## 3. 交付与发版门禁

```bash
python -B -m unittest discover -s tests -v
python -B tools/run_security_eval.py
python -B tools/build_workbuddy_zips.py --out-dir dist
python -B tools/validate_skill.py skills/repo-xray --zip dist/repo-xray-workbuddy.zip
python -B tools/generate_sbom.py --zip dist/repo-xray-workbuddy.zip --skill-dir skills/repo-xray --out dist/sbom.cdx.json
python -B skills/repo-xray/scripts/repo_safety.py skills/repo-xray --strict
```
- 打 `v*` 标签由 `.github/workflows/release.yml` 校验 `tag == SKILL.md version` 且提交位于 `origin/main` 历史后，在只读 `build` Job 完成全量验证与确定性打包，再由无仓库代码检出的 `publish` Job 签发 `actions/attest-build-provenance` 并发布附带 `repo-xray-workbuddy.zip`、`sbom.cdx.json` 与 `SHA256SUMS.txt` 的 GitHub Release。
- 借用社区贡献者补丁、思路或样例时，commit 强制附 `Co-authored-by: <name> <email>`。
