# 架构与官方接口

## 代码结构

| 模块 | 职责 |
| --- | --- |
| `mcp.py` | MCP 服务、工具注册和本机审批命令 |
| `api.py` | Mihomo REST 请求、认证、响应和日志流 |
| `config.py` | SMB 文件访问、YAML 编辑、备份及配置事务 |

## 数据路径

```text
ChatGPT → OpenAI MCP Tunnel → openSUSE tunnel-client → stdio FastMCP
                                                         ├─ HTTP(S) → Mihomo 控制器
                                                         ├─ SMB3 → Unraid 配置文件
                                                         └─ 本机 → 校验器、可选审批、备份、事务记录
```

httpx 异步处理 REST 和日志流。阻塞式 smbclient 操作在工作线程执行。ruamel.yaml 保留字段顺序、引号和规则关联注释。结构化编辑要求单文档映射并拒绝重复键。编辑保留锚点、别名和合并关系，可在本地映射中覆盖继承条目。直接编辑共享或继承的容器、删除继承条目均会被拒绝。候选 YAML 序列化后重新解析，对照预期编辑检查全配置的有效值。预览提供脱敏的结构差异，原始 YAML 仍用于哈希、备份和恢复。

## 对照来源

接口以 Mihomo v1.19.34 为参考。部署时应核对目标版本及路由。[官方文档](https://wiki.metacubex.one/) · [API 文档](https://wiki.metacubex.one/api/) · [v1.19.34 源码](https://github.com/MetaCubeX/mihomo/tree/v1.19.34)

| 领域 | 方法和路径 | 实现约定 |
| --- | --- | --- |
| 状态 | GET `/version`、`/configs`、`/connections` | 返回字段白名单 |
| 流式诊断 | GET `/traffic`、`/memory`、`/logs` | 读取换行分隔 JSON。内存跳过流中的首条初始化样本。日志限定窗口并输出安全分类 |
| 代理与策略组 | GET `/proxies`、`/group` 和对应对象路径 | 名称按路径段编码，选择只支持 Selector |
| 延迟与选择 | GET `/proxies/{name}/delay`、`/group/{name}/delay`，PUT `/proxies/{name}` | 探测 URL 由部署者固定。非 Selector 逐节点测量，以保留手动选择 |
| Provider | GET `/providers/proxies`、`/providers/rules`，PUT 两类对象路径，GET `/providers/proxies/{name}/healthcheck` | 规则 Provider 详情从列表取得 |
| DNS | GET `/dns/query?name=…&type=…`，POST `/cache/dns/flush` | 查询控制器 DNS 并按记录类型脱敏。Hosts 生效探测走 DNS 监听端口 |
| 持久化重载 | PUT `/configs?force=true` | 发送容器内绝对 `path` 和空 `payload`，期待 HTTP 204 |
| 活动规则 | GET `/rules` | 比较规则数量及可映射规则的类型、目标、内容和顺序 |

组延迟与 Provider 方法分别按 [策略组源码](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/route/groups.go) 和 [Provider 源码](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/route/provider.go) 实现。重载会解析并应用配置，即使请求使用 `payload`。预检采用本机同版本 `mihomo -t -d … -f …`，同时检查进程退出状态和成功标记。[重载源码](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/route/configs.go) · [CLI 源码](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/main.go)

### 其他开源 MCP 项目

[clash-verge-mcp](https://github.com/sujushit-code/clash-verge-mcp) 把控制器端点映射为小粒度 stdio 工具。它的命名管道和凭据发现针对本地 Clash Verge，openSUSE 到 NAS 的链路采用显式 HTTP(S) 地址和 SMB 设置。[clash-control-mcp](https://github.com/huaqing0/clash-control-mcp) 的变更工作区、脱敏预览和补偿回滚适合作为事务参考，其桌面适配器会协调 Clash Verge 自己的配置状态。本项目通过本机文件锁、SMB 读回和控制器探针验证目标。

## 事务和边界

预览绑定部署目标、原始哈希和候选哈希，15 分钟有效。应用时使用同一个本机目录下的跨进程锁，检查原始哈希、候选哈希及校验器版本。用户授权由客户端确认，部署可额外要求本机审批。备份原始字节并写入事务记录后，在配置同目录创建独占临时文件，读回校验，再请求 SMB 替换，最后重新读取配置。写入失败、重载超时和验证失败都进入恢复判定，且保留第三方写入的内容。详见[恢复文档](recovery.md)。

Samba 的配置、ACL、共享模式和 Docker 挂载形式会影响重命名行为。请求丢失与服务器已执行替换可以同时发生。MCP 的文件锁只协调共用同一状态目录的本机进程。外部编辑器仍可能在最后一次哈希检查与 SMB 替换之间写入。SMB 连接建立有超时，已发出的阻塞 SMB 请求由底层协议栈终止，不能按 MCP 请求取消时间推断它已经结束。

工具只返回授权字段，配置凭据、订阅 URL、DNS 上游 URL、日志自由文本、TXT 和其他自由格式 DNS 数据会被隐藏。诊断仍会显示必要的域名、内网地址和组名。节点、组及 Provider 名称应使用业务标签，避免把凭据放在名称中。控制器及 SMB 原始异常不进入工具返回。原始备份和编辑预览保存在本机私有目录，只对服务用户可读。
