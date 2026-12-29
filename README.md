# qx-rules

面向 Quantumult X 与 Surge 的可扩展原生规则总仓库，采用 **清单驱动（`sources.json`）+ 零依赖转换脚本（`scripts/build.py`）+ GitHub Actions 自动构建** 架构。

一套 `sources.json` 清单同步输出双端规则：
- `ruleset/`：Quantumult X 原生三段格式（`TYPE,VALUE,POLICY`），可直接配合 `opt-parser=false` 拉取，无需依赖外部资源解析器。
- `ruleset-surge/`：Surge 标准 `RULE-SET` 两段格式（`TYPE,VALUE`，不含策略名与 `no-resolve`），由 Surge 配置端按需附加策略及参数。

## 目录结构

```text
.
├── sources.json                  # 上游规则源清单（唯一维护入口）
├── scripts/
│   └── build.py                  # Python 3 标准库转换与校验脚本
├── ruleset/                      # 自动构建生成的 QX 原生规则（ruleset/<name>.list）
├── ruleset-surge/                # 自动构建生成的 Surge RULE-SET 规则（ruleset-surge/<name>.list）
├── custom/                       # 预留手动静态规则目录（脚本永不修改或清空）
└── .github/
    └── workflows/
        └── update.yml            # 定时/变更/手动触发的自动构建工作流
```

## 扩展与新增规则

只需编辑 `sources.json`，向数组追加一条配置并提交到 `main` 分支，GitHub Actions 会自动拉取、转换、校验并生成 `ruleset/<name>.list`：

```json
{
  "name": "example",
  "url": "https://raw.githubusercontent.com/.../example.list",
  "policy": "PROXY",
  "min_lines": 5,
  "strict": false
}
```

字段说明：

| 字段 | 说明 |
| --- | --- |
| `name` | 输出文件名（最终生成 `ruleset/<name>.list`） |
| `url` | 上游纯文本规则链接 |
| `policy` | 写入三段格式第三段的默认策略名（在 QX 中仍可由 `force-policy` 覆盖） |
| `min_lines` | 最小有效规则行数阈值，低于该值判定失败并保留旧文件 |
| `strict` | `true` 时要求与上游有效规则严格 1:1 行数一致，遇到未知规则类型直接失败；`false` 时跳过不支持的类型并保序去重 |

## 转换与防呆机制

- **类型标准化**：支持 `DOMAIN-SUFFIX` / `HOST-SUFFIX`、`DOMAIN` / `HOST`、`DOMAIN-KEYWORD` / `HOST-KEYWORD`、`DOMAIN-WILDCARD` / `HOST-WILDCARD`、`IP-CIDR`、`IP-CIDR6` / `IP6-CIDR`、`IP-ASN`、`GEOIP`、`USER-AGENT` 映射为 Quantumult X 原生大写类型名。
- **三段标准化**：自动剥离注释与 Surge 专属修饰词（`no-resolve`、`extended-matching`、`force-remote-dns`、`pre-matching`），统一输出 `TYPE,VALUE,POLICY`。
- **故障隔离**：逐条独立拉取与校验；单条失败绝不覆盖 `ruleset/` 中的旧文件，健康条目照常提交更新，最后由 Actions 抛出非零退出码告警。
- **无无效提交**：规则文件内不写入动态时间戳，上游无变化时不会产生空提交。

## 订阅引用方式

### Quantumult X（`[filter_remote]`，`opt-parser=false`）

- **jsDelivr CDN**：
  `https://fastly.jsdelivr.net/gh/Leokanf/qx-rules@main/ruleset/<name>.list`
- **GitHub Raw**：
  `https://raw.githubusercontent.com/Leokanf/qx-rules/main/ruleset/<name>.list`

### Surge（`[Rule]`，`RULE-SET`）

- **jsDelivr CDN**：
  `https://fastly.jsdelivr.net/gh/Leokanf/qx-rules@main/ruleset-surge/<name>.list`
- **GitHub Raw**：
  `https://raw.githubusercontent.com/Leokanf/qx-rules/main/ruleset-surge/<name>.list`

## 自动构建频率

- **定时构建**：每天 `23:00 UTC`（北京时间 `07:00`）自动同步上游并更新。
- **变更触发**：推送 `sources.json` 或 `scripts/build.py` 到 `main` 分支时自动构建。
- **手动触发**：支持在 GitHub Actions 页面点击 `Run workflow` 或执行 `gh workflow run update.yml`。
