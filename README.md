# Mihomo MCP Server

在 openSUSE 上原生运行，通过 OpenAI MCP Tunnel 将 Mihomo 管理工具接入 ChatGPT。服务用 HTTP(S) 查询和管理运行状态，通过 Python SMB 客户端读写 Unraid 上指定的 YAML 文件。

| 功能 | 用途 |
| --- | --- |
| 运行诊断 | 版本、配置、流量、内存、连接、限时日志和 DNS 查询 |
| 代理与 Provider | 查看和切换 Selector、测试延迟、更新代理与规则 Provider、触发健康检查 |
| 持久化配置 | 查询及编辑 Hosts、Nameserver Policy、Fake-IP Filter 和有序规则 |
| 变更事务 | 脱敏预览、客户端确认、Mihomo 原生预检、字节级备份、重载验证和失败回滚 |

## 快速开始

在装有 uv 的系统上执行，示例使用 Nushell。

```nu
uv sync --locked
cp .env.example .env
^chmod 600 .env
uv run --locked mihomo-mcp serve
```

填写 `.env` 中的实际地址和凭据后，通过 MCP 客户端调用 `check_api` 和 `list_hosts`。默认关闭运行时写入和持久化写入。配置完善并显式启用写入后，由客户端处理用户授权，生成预览后用同一个变更 ID 调用 `validate_config_change` 和 `apply_config_change`。应用后重新读取相关配置和运行状态。

需要本机审批时，设为 `REQUIRE_LOCAL_CONFIG_APPROVAL=true` 并在应用前执行：

```nu
uv run --locked mihomo-mcp approve '<change_id>'
```

审批命令会显示脱敏预览，并要求在本机输入完整变更 ID。恢复备份须单独取得用户确认。

## Split DNS

在 Mihomo 启用 DNS 及 `dns.use-hosts`，并确保 iKuai 下发的 DNS 路径能把客户端查询送到 Mihomo 的 DNS 监听器。调用 `set_host`，传入 `domain=plex.example.com` 和 `value=10.10.10.32`。应用后在局域网客户端查询该域名，确认 A 记录为内网地址。使用 Fake-IP 时，还应核对现有过滤模式和例外规则。[部署说明](docs/deployment.md)

## 本地验证

```nu
uv lock --check
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
```

测试使用模拟 API、模拟 SMB 和合成 YAML。stdio 测试启动实际 CLI 子进程，检查初始化、工具枚举和调用。

- [架构和 API 依据](docs/architecture.md)
- [openSUSE 部署和 Tunnel Profile](docs/deployment.md)
- [MCP 工具及参数](docs/tools.md)
- [事务恢复和 NAS 独立恢复](docs/recovery.md)
