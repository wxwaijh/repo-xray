# AGENTS.md — `repo-xray` 协作宪法与社区 PR 处理守则

任何人类或 AI Agent 在本仓库修改代码、处理 Issue 或评审社区 PR 前，**必须先读本文件与 [LESSONS.md](LESSONS.md)**。

## 1. 核心架构红线（已拍板决策，严禁回退）

1. **零侵入单点定位**：`skills/repo-xray/`（`GitHub找轮子X光`）只负责 GitHub 宽筛、源码骨架 X 光透视与首道反投毒安全审查，**绝不接管或强绑用户的整体开发工作流**。
2. **运行时零第三方依赖 & 绝不静默装包**：`skills/repo-xray/scripts/` 仅允许使用 Python 3 标准库；探测本机专业扫描器仅用只读 `shutil.which`，严禁静默安装任何外部工具。
3. **免 Token 与只读最小权限**：`scout_github.py` 仅向 `api.github.com` 发起只读 HTTPS GET 请求，严禁加遥测或外发任何本地文件。
4. **离线单测 + 自扫零误报**：单元测试永不连外网；`skills/repo-xray/` 自扫必为 `🟢 CLEAN`，根文档 `README.md` / `README_EN.md` 不得触发 `HIGH`/`CRITICAL` 误报。
5. **WorkBuddy ZIP 合规铁律**：ZIP 根目录直见 `SKILL.md`（无外层多余目录）、无 `__pycache__`/`.pyc`、YAML Frontmatter 含 `: ` 的长字符串必须包裹双引号、包内文档不引用不存在的 `.py` 文件名。

## 2. 社区 PR 先查害再审功能（Look for Harm First）

在本地运行或合并任何外部 PR 前先扫 diff；命中以下任意一条**立刻急停交维护者人工审查**：
- 修改 `.github/workflows/`、发版脚本、权限声明或密钥引用；
- 新增 `api.github.com` 以外的网络请求、外发上传或环境变量/凭据目录读取；
- 引入第三方依赖、二进制/混淆块、动态执行（`eval`/`exec`/`shell=True`）或静默安装命令；
- 回退第 1 节已拍板的架构红线。

## 3. 交付与发版门禁

```bash
python -B -m unittest discover -s tests -v
python -B tools/build_workbuddy_zips.py --out-dir dist
```
- 打 `v*` 标签由 `.github/workflows/release.yml` 自动跑全量回归并发布附带 `repo-xray-workbuddy.zip` 与 `SHA256SUMS.txt` 的 GitHub Release。
- 借用社区贡献者补丁、思路或样例时，commit 强制附 `Co-authored-by: <name> <email>`。
