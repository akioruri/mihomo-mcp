# openSUSE 部署

## 准备

使用有权访问 Mihomo 控制器和 NAS SMB 共享的 openSUSE 用户，安装 uv 和 Python 3.15。用同一用户运行 Tunnel、保管状态目录并执行可选的本机审批。

锁定的 `lupa==2.8` 在 Linux x86_64 的 CPython 3.15 环境下需要从源码构建。若系统缺少构建工具，先安装 `make`、GCC 和 C 标准库头文件。遇到 `FileNotFoundError: 'make'` 时，执行以下命令后重试同步。

```nu
sudo zypper install make gcc glibc-devel
```

```nu
uv python install 3.15
cd /home/username/apps/mihomo-mcp
uv sync --locked --python 3.15
cp .env.example .env
^chmod 600 .env
```

| 参数 | 配置要求 |
| --- | --- |
| `MIHOMO_API_URL` / `MIHOMO_API_SECRET` | openSUSE 可达的控制器地址及其 Bearer 密钥。优先使用验证证书的 HTTPS 或独立可信管理网 |
| `SMB_HOST` / `SMB_SHARE` | Unraid 主机名或 IP 和专用共享名 |
| `SMB_USERNAME` / `SMB_PASSWORD` | 独立 SMB 账号。用 NAS ACL 将其限制在配置所在位置 |
| `SMB_CONFIG_PATH` | 共享内相对路径，例如 `mihomo/config.yaml` |
| `MIHOMO_REMOTE_CONFIG_PATH` | 同一文件在容器内的绝对路径，例如 `/etc/mihomo/config.yaml` |
| `MIHOMO_VALIDATOR` / `MIHOMO_VALIDATOR_HOME` | 与目标同版本的 Mihomo 二进制及专用工作目录，均使用绝对路径 |
| `STATE_DIR` / `BACKUP_DIR` | openSUSE 本地状态和备份目录，由服务用户独占，权限为 `0700` |
| `DNS_PROBE_HOST` / `DNS_PROBE_PORT` | Mihomo 的实际 DNS 监听 IP 和端口，适用于启用 Hosts 效果验证 |
| `DNS_EXPECTED_ANSWERS` | 可选 JSON 映射，用于预置 Nameserver Policy 或 Fake-IP 行为探针 |
| `ENABLE_RUNTIME_WRITES` / `ENABLE_CONFIG_WRITES` | 默认均为 `false`，分别控制运行时修改和持久化应用 |
| `REQUIRE_LOCAL_CONFIG_APPROVAL` | 默认 `false`，由 MCP 客户端负责授权和确认。设为 `true` 时，应用还须经过本机审批 |

原生预检为可选功能。未设置 `MIHOMO_VALIDATOR` 时，校验和应用结果报告 `native.status=skipped` 及原因 `binary_not_configured`。如果配置了二进制，原生预检必须成功且版本须与控制器一致。校验工具返回的 `native.reason` 可区分二进制不可执行、目录无效、版本命令异常、临时文件问题及配置测试失败。

原生预检使用独立目录，按生产配置需要预置版本匹配的 GEO 文件和 Provider 资源。校验器可能读取相对路径关联资源或下载缺失数据。用服务账号和隔离目录部署，按需在 openSUSE 上限制校验器网络权限。使用了架构特性或构建标签时，确认本机校验器也具备相同功能。容器路径在 Mihomo 工作目录之外时，按官方文档配置容器的 `SAFE_PATHS`。

先在测试共享验证同目录创建、读回和替换权限。确认替换后权限和容器内文件保持可用。Docker 应挂载配置所在目录，确保新的文件对象对容器可见。单文件 bind mount 可能继续指向替换前的文件对象。SMB 默认启用加密和签名。

## Tunnel Profile

此项目符合官方 stdio 子进程接入方式。本地已验证 MCP 握手和工具枚举。端到端验收需要你的 Tunnel Profile 和运行密钥。[OpenAI Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) · [tunnel-client 配置](https://github.com/openai/tunnel-client/blob/master/docs/configuration.md)

以已部署的 tunnel-client 为例，使用 CLI 生成本机 stdio Profile。替换路径和 Tunnel ID，按现有凭据管理方式提供运行密钥。

```nu
let tunnel_id = 'tunnel_0123456789abcdef0123456789abcdef'
let mcp_command = '/home/username/.local/bin/uv --directory /home/username/apps/mihomo-mcp run --locked --no-sync mihomo-mcp serve'
tunnel-client init --sample sample_mcp_stdio_local --profile mihomo --tunnel-id $tunnel_id --mcp-command $mcp_command
tunnel-client doctor --profile mihomo --explain
tunnel-client run --profile mihomo
```

`uv --directory` 让 stdio 子进程和本机审批 CLI 使用同一个项目目录及 `.env`。一个 stdio Tunnel ID 同时只运行一个客户端实例。服务使用私有 stdio，连接认证和授权由 Tunnel 与 ChatGPT 工作区集成负责。启用持久化写入前，确认该集成仅供获授权的用户或工作区访问。在 ChatGPT 用该 Tunnel 接入后，先调用 `check_api`、`list_hosts` 和 `get_traffic`，再在隔离配置中验收写入事务。

### systemd user service

可把下列内容纳入现有 Tunnel 服务模板。示例仅用于管理员自行部署。若现有模板已有安全凭据管理，沿用原方式。

```ini
[Unit]
Description=Mihomo MCP Tunnel

[Service]
Type=simple
WorkingDirectory=%h/apps/mihomo-mcp
ExecStart=%h/.local/bin/tunnel-client run --profile mihomo
EnvironmentFile=%h/.config/tunnel-client/mihomo-runtime.env
Restart=on-failure
RestartSec=5s
UMask=0077

[Install]
WantedBy=default.target
```

运行密钥文件应由服务用户独占。使用现有 Profile 的凭据后端时可以删除示例中的 `EnvironmentFile`。手动安装 unit 后，可以用以下命令加载并启动。

```nu
systemctl --user daemon-reload
systemctl --user enable --now mihomo-mcp-tunnel.service
systemctl --user status mihomo-mcp-tunnel.service
```

### 更新现有服务

把更新部署到实际 MCP 项目目录，在其 `.env` 中设为 `ENABLE_CONFIG_WRITES=true` 和 `REQUIRE_LOCAL_CONFIG_APPROVAL=false`，核对 systemd 或 Tunnel 的同名环境变量。用原服务用户同步依赖并重启：

```nu
uv sync --locked --python 3.15
systemctl --user restart mihomo-mcp-tunnel.service
systemctl --user is-active mihomo-mcp-tunnel.service
```

重启后调用 `check_api` 和 `validate_config`，写入及回滚验收使用隔离配置。

### 诊断 SMB 替换

在 Tunnel 的服务用户、项目目录和实际环境下运行下列本机命令。如果服务通过 systemd 或 Tunnel Profile 注入 SMB 环境变量，运行探测时使用同一份环境。

```nu
uv run --locked mihomo-mcp probe-smb
```

命令使用相同的 SMB 会话设置和事务锁，在配置所在目录独占创建随机命名的测试文件，检查创建、写入、覆盖内容、重命名、覆盖重命名、删除及测试文件备份恢复。探测目标始终是测试文件。命令尝试清理每个已创建的测试文件，报告清理失败的文件名，并在任一步失败时返回非零退出码。错误输出仅含步骤、异常类型、可用的 errno 和 NTSTATUS 等安全字段。正式事务发生 SMB 替换异常时，同样在事务结果和日志的 `smb` 字段记录诊断。

若事务诊断指向 `create_temp`，比较 `create_plain_txt`、`create_plain_tmp`、`create_dot_txt` 和 `create_production_temp`。四项都使用生产的独占创建模式 `xb`，对照普通名称、点文件、`.tmp` 后缀和准确的生产命名 `.mihomo-mcp-<32 位随机 ID>.tmp`。如果准确命名失败，探测再用新的独立文件测试只请求 `FILE_WRITE_DATA`。这项测试用于区分服务器是否拒绝客户端默认请求的写入属性或扩展属性权限。生产写入参数不受探测影响。

若只有某类名称失败，核对该共享生效的 Samba `veto files` 及用户级规则。若普通名称也失败，先核对实际生效的 `SMB_USERNAME`、`SMB_SHARE` 和 `SMB_CONFIG_PATH`，再分别检查共享对该会话的只读设置和底层目录 ACL 对映射用户的创建权限。可在 Unraid 端用相同账户通过第二个 SMB 客户端在同一目录复测，以区分共享或目录配置与客户端请求差异。诊断范围仅限该账户和目标目录。

## iKuai Split DNS 验收

1. 核对 LAN 客户端通过 DHCP 得到的 DNS 服务器及其转发路径。Mihomo 监听的是非标准端口时，客户端需通过能转发到该端口的 LAN DNS 入口访问。
2. 在现有 YAML 中检查 `dns.enable` 和 `dns.use-hosts`。为 `plex.example.com` 预览并写入 `10.10.10.32`。
3. 使用 LAN 客户端实际使用的 DNS 地址验证 A 记录和访问结果。此终端示例假定系统已提供 `dig`。

```nu
let lan_dns = '10.10.10.1'
dig $'@($lan_dns)' plex.example.com A +short
```

客户端或转发器可能缓存旧结果。需要清缓存时按实际路径处理，`flush_dns_cache` 只清 Mihomo DNS 缓存。REST DNS 诊断、监听器探针和客户端查询分别覆盖不同层次。
