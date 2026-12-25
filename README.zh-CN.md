# actiongate

[![CI](https://github.com/LeeJUNhao791/actiongate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/actiongate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/actiongate?include_prereleases)](https://github.com/LeeJUNhao791/actiongate/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

**面向 GitHub Actions AI 编程代理工作流的离线确定性静态安全门禁 — 毫秒级捕获 “PromptPwnd” 不可信输入注入、过度授权的工具与权限范围以及 `pull_request_target` 供应链陷阱，无需 PyYAML，零第三方运行时依赖。**

> 预览版（`v0.1.0-preview.1` / PEP 440 `0.1.0rc1`）：建议在全新虚拟环境中从源码安装（`pip install --no-deps -e .`）。`actiongate --version` 输出 `actiongate 0.1.0rc1`。

*纯 Python 3.11+ 标准库 &middot; 零 PyYAML / 零第三方运行时依赖 &middot; 100% 离线严格只读 &middot; 跨平台（Linux / macOS / Windows）*

[离线演示输出](docs/assets/actiongate-demo-transcript.txt) &middot; [演示运行脚本](examples/run_demo.py) — *15 秒终端 GIF 与概览 SVG 完全由 Python 标准库基于内置合成工作流样例（[`examples/vulnerable-workflows/`](examples/vulnerable-workflows/) 与 [`examples/hardened-workflows/`](examples/hardened-workflows/)）的真实离线 CLI 运行结果渲染，仅使用无害占位令牌，不包含任何私有仓库或真实线上 CI 记录。*

![actiongate 15 秒离线 GitHub Actions AI 编程代理安全门禁演示](docs/assets/actiongate-demo.gif)

![actiongate 捕获 PromptPwnd 注入、write-all 权限、高敏密钥挂载、无限制工具与 PR 头提交检出 vs 加固通过对比概览](docs/assets/actiongate-demo.svg)

---

## 为什么需要 `actiongate`？

越来越多团队将 AI 编程代理 — `anthropics/claude-code-action`、`google-github-actions/run-gemini-cli`、`openai/codex-action`、`github/copilot-*` 以及 `cline` / `aider` / `opencode` 命令行工具 — 直接接入 GitHub Actions 工作流。只要一处配置疏忽，任何外部提交的 Issue、PR 正文或评论就可能演变为远程代码执行与密钥外泄（“PromptPwnd”）：不可信的 `${{ github.event.comment.body }}` 或 `${{ github.event.issue.body }}` 在缺乏 `author_association` 信任门控时直灌 AI 提示词；作业省略 `permissions:` 或直接声明 `permissions: write-all`；高价值发布/云端密钥（`NPM_TOKEN`、`PYPI_TOKEN`、`AWS_SECRET_ACCESS_KEY`、`GH_PAT`、`SIGNING_KEY` 或 `secrets: inherit`）暴露在代理运行环境中；危险工具参数（`Bash(*)`、`Bash(gh *)`、`Bash(curl *)`、`--dangerously-skip-permissions`、`--yolo`、`WebFetch`、`--mcp-config`）将完整 Shell 与外网控制权交给攻击者；`pull_request_target` 检出不可信 PR 源分支提交；AI 动作漂浮在可变的 `@main` 或 `@beta` 引用上。

`actiongate` 仅使用 Python 3.11+ 标准库（内置缩进感知 GitHub Actions YAML 与 `${{ ... }}` 表达式分析器）执行高速、确定、严格只读的离线门禁：

1. **`AC1xx` PromptPwnd 不可信输入流检测** — 自动识别 AI 编程代理动作与 CLI 步骤，跨步骤追踪 `$GITHUB_OUTPUT` / `steps.<id>.outputs.*` 污点，拦截外部触发器中缺少严格 `OWNER`/`MEMBER`/`COLLABORATOR` `author_association` 门控的直接提示词/参数/`run:` 插值（`AC101`），并检出缺少信任门控或显式不可信数据边界的 `env:` 间接消费（`AC102`）。
2. **`AC2xx` 代理 CI 爆炸半径与工具权限审计** — 检出 AI 代理作业上的 `permissions: write-all`、高危写权限（`contents`、`packages`、`id-token`、`actions`、`security-events`）或缺失的 `permissions:` 块（`AC201`）；捕获挂载到 AI 代理步骤/作业的高价值发布/云端/管理/签名密钥及 `secrets: inherit`（`AC202`）；拦截无限制工具白名单与审批绕过参数（`Bash(*)`、`Bash(gh *)`、`Bash(curl *)`、`--dangerously-skip-permissions`、`--yolo`、`--approval-mode=yolo`、`WebFetch`、`--mcp-config`），同时正确放行 `disallowed_tools` 禁用列表（`AC203`）。
3. **`AC3xx` 危险检出与供应链固定校验** — 捕获 `pull_request_target` 工作流在运行 AI 代理或仓库脚本的作业中检出不可信 PR 头引用（`head.sha`、`head.ref`、`github.head_ref`）（`AC301`），检出第三方 AI 代理动作使用浮动分支或标签（`@main`、`@master`、`@v1`、`@beta`）而非 40 位十六进制提交 SHA（`AC302`），并检测工作流 YAML 中隐藏的 BiDi / 零宽 / Unicode 标签隐写字符（`AC303`）。

---

## 15 秒快速上手

### 免安装直接运行

```bash
PYTHONPATH=src python -B -m actiongate --version
python -B examples/run_demo.py
```

### 从源码可编辑安装

```bash
python -m pip install --no-deps -e .
actiongate --version
```

### 核心工作流示例

```bash
# 1. 在合成脆弱工作流样例上捕获 AC101-AC302（退出码 1）并生成只创建报告包
actiongate scan examples/vulnerable-workflows --out ./actiongate-report

# 2. 验证加固后的合成工作流干净通过（退出码 0）
actiongate scan examples/hardened-workflows

# 3. 扫描工作流目录或单个 YAML 文件、调整 --fail-on 或输出 JSON / Markdown / HTML
actiongate scan .github/workflows --fail-on high --format json
actiongate scan .github/workflows/ci.yml --format markdown
```

---

## 确定性检测规则表（`AC101`–`AC303`）

| 规则编号 | 规则族 | 严重级别 | 检测内容 |
| :---: | :---: | :---: | :--- |
| `AC101` | `AC1xx` | high | 外部可控事件（`issues`、`issue_comment`、`pull_request_target`、`pull_request_review_comment`、`discussion`、`discussion_comment`、`workflow_run`）触发的工作流将不可信 `github.event.*` 或污点步骤输出直接插值到 AI 代理 prompt/args/`run:`，且缺少 `OWNER`/`MEMBER`/`COLLABORATOR` `author_association` 门控。 |
| `AC102` | `AC1xx` | medium | AI 代理步骤通过 `env:` 间接消费不可信 `github.event.*` 文本，且缺少 `author_association` 信任门控或显式不可信数据提示词边界。 |
| `AC201` | `AC2xx` | high | 包含 AI 代理步骤的作业声明了 `permissions: write-all`、高危写权限（`contents`、`packages`、`id-token`、`actions`、`security-events`），或同时省略了工作流级与作业级 `permissions:` 块。 |
| `AC202` | `AC2xx` | high | AI 代理作业或步骤在 `env:`/`with:` 中挂载高价值发布/云端/管理/签名密钥（`NPM_TOKEN`、`PYPI_TOKEN`、`AWS_SECRET_ACCESS_KEY`、`GCP_*`、`DOCKER_*`、`GH_PAT`、`ADMIN_TOKEN`、`SIGNING_KEY`）或声明 `secrets: inherit`。 |
| `AC203` | `AC2xx` | high | AI 代理步骤授予危险的无限制工具权限或审批绕过标志（`Bash(*)`、`Bash(gh *)`、`Bash(curl *)`、`--dangerously-skip-permissions`、`--yolo`、`--approval-mode=yolo`、`WebFetch`、`--mcp-config`、`mcp_config`）。 |
| `AC301` | `AC3xx` | high | `pull_request_target` 工作流在运行 AI 代理或执行仓库脚本的作业中使用 `actions/checkout` 显式检出不可信 PR 头引用（`head.sha`、`head.ref`、`github.head_ref`）。 |
| `AC302` | `AC3xx` | medium | 第三方 AI 代理动作（`uses: owner/action@ref`）使用浮动分支或标签（`@main`、`@master`、`@v1`、`@beta`）而非不可变的 40 位十六进制提交 SHA。 |
| `AC303` | `AC3xx` | high | 工作流 YAML 注释、提示词或表达式中存在隐藏的 BiDi 方向覆盖/隔离控制符、零宽字符、内嵌 BOM 或 Unicode 标签隐写字符。 |

---

## CLI 参考与三态退出码契约

| 命令 | 用途 | 关键参数 |
| --- | --- | :--- |
| `actiongate scan <target-path>` | 对仓库根目录（含 `.github/workflows/`）、工作流目录或单个 `.yml`/`.yaml` 文件执行离线只读扫描 | `--format text\|json\|markdown\|html`, `--out <new-dir>`, `--fail-on high\|medium\|low`, `--max-files 500`, `--max-file-bytes 2097152` |
| `actiongate --version` | 输出已安装的 PEP 440 版本号（`actiongate 0.1.0rc1`）并退出 `0` | — |

### 三态退出码契约

| 退出码 | 状态 | 含义 |
| :---: | :---: | :--- |
| `0` | `pass` | 未触发达到或超过 `--fail-on` 阈值的阻塞问题（或 `--version` 成功执行）。 |
| `1` | `fail` | 工作流已完成检查；至少一条 `AC101`–`AC303` 问题达到或超过 `--fail-on` 阈值。 |
| `2` | `unable` | 参数无效、目标缺失/为空/非 YAML、目录下无工作流文件、文件超限/二进制、`..` 路径穿越、软链接/Windows 重解析点逃逸、YAML 语法损坏（`E_MALFORMED_YAML`）或已存在的 `--out` 路径被拒（`E_OUTPUT_EXISTS`）。 |

---

## 诚实离线边界与安全保证

- **本地工作流 YAML 静态分析与外部可复用工作流**：`actiongate` 仅离线分析本地 `.yml`/`.yaml` 文件，零网络请求、零 PyYAML，不会拉取跨仓库远程可复用工作流实现，也无法读取 GitHub 仓库/组织网页端配置（例如分支保护或组织级默认 `GITHUB_TOKEN` 策略）。
- **纯合成演示样例与纯标准库视觉资产**：[`examples/vulnerable-workflows/`](examples/vulnerable-workflows/)、[`examples/hardened-workflows/`](examples/hardened-workflows/)、演示文本、概览 SVG 与 15 秒 GIF 均通过 [`examples/run_demo.py`](examples/run_demo.py) 仅使用 Python 3.11+ 标准库在本地生成，仅包含无害合成占位令牌（`ghp_syntheticDemoToken000000`，且在全部报告中自动擦除为 `<REDACTED_SECRET>`），绝不包含真实密钥、私有工作流或宿主机路径。
- **失败关闭安全护栏与只创建报告**：强制限制扫描文件数与单文件体积上限，拒绝 `..` 路径穿越与 POSIX 软链接 / Windows 重解析点（`exit 2`），对损坏或 Tab 缩进 YAML 失败关闭（`E_MALFORMED_YAML`），并以严格只创建模式（`O_CREAT | O_EXCL`）写入 `--out <new-dir>`（`report.json`、`report.md`、`report.html`）。
- **强制脱敏与零脚本 CSP HTML**：跨 stdout、stderr、JSON、Markdown 与零脚本 CSP 加固版 HTML（`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`）自动将宿主机用户路径（含 Windows 混合斜杠如 `C:\Users/name`）脱敏为 `<USER_HOME>`、密钥前缀擦除为 `<REDACTED_SECRET>`，并对 HTML 实体与隐藏 Unicode 控制字符进行完整转义。

---

## 本地验证

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

另见 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、[CHANGELOG.md](CHANGELOG.md) 与 [LICENSE](LICENSE)。
