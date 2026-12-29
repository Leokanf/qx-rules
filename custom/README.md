# Custom Rules

本目录预留用于存放手动维护的静态 Quantumult X 原生规则（例如 `custom/my-direct.list`、`custom/my-proxy.list`）。

- `scripts/build.py` 与 GitHub Actions 工作流**绝不会**修改、覆盖或清空本目录中的任何文件。
- 放入本目录的 `.list` 文件可直接通过 GitHub Raw 或 jsDelivr 在 Quantumult X 的 `[filter_remote]` 中订阅，并建议设置 `opt-parser=false`。
