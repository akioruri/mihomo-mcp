# MCP 工具

## 运行时

| 能力 | 工具 |
| --- | --- |
| 状态 | `check_api`、`get_version`、`get_runtime_config`、`get_connections`、`get_traffic`、`get_memory`、`get_logs` |
| 代理和组 | `get_proxies`、`get_proxy_groups`、`get_proxy_group`、`test_proxy_delay`、`test_group_delay`、`select_proxy` |
| 代理 Provider | `get_proxy_providers`、`get_proxy_provider`、`update_proxy_provider`、`healthcheck_proxy_provider` |
| 活动规则和规则 Provider | `get_runtime_rules`、`get_rule_providers`、`get_rule_provider`、`update_rule_provider` |
| DNS | `query_dns`、`flush_dns_cache` |

延迟测试接收 `name` 和毫秒单位的 `timeout_ms`，默认 3000。目标 URL 使用部署设置。测试订阅节点时可提供 `provider_name`。节点名中的斜杠和反斜杠会被拒绝。组测试支持 `limit` 和 `offset`，测试非 Selector 组时按成员逐个探测。日志的采集窗口默认为 3 秒、最多 25 条，上限 10 秒和 100 条。日志工具只提供采集期间的安全诊断字段。流量单位分别为字节每秒和累计字节，内存单位为字节。

`select_proxy`、Provider 更新与健康检查、DNS 清缓存需要开启 `ENABLE_RUNTIME_WRITES`。策略组选择由 Mihomo 控制器管理，Mihomo 的 Profile 可能缓存该选择。

## 持久化

| 能力 | 工具 |
| --- | --- |
| 配置读取 | `get_config_section`、`get_dns_config`、`list_hosts`、`list_rules` |
| Hosts 预览 | `set_host`、`remove_host` |
| DNS 配置预览 | `set_nameserver_policy`、`remove_nameserver_policy`、`add_fake_ip_filter`、`update_fake_ip_filter`、`remove_fake_ip_filter` |
| 规则预览与检查 | `add_rule`、`update_rule`、`remove_rule`、`move_rule`、`check_rule_conflicts` |
| 事务 | `preview_config_change`、`validate_config`、`validate_config_change`、`apply_config_change`、`get_transaction_status` |
| 备份与恢复 | `create_backup`、`list_backups`、`restore_config` |

规则和 Fake-IP Filter 索引从 0 开始。编辑按提交顺序执行，后续索引以之前的编辑结果为准。省略规则的 `position` 时在首个 `MATCH` 前插入，找不到 `MATCH` 时追加。移动的 `position` 是移动后的最终索引。规则检查会提示重复、MATCH 遮挡和可直接判定的域名冲突。

向 `preview_config_change` 提交多个结构化操作的示例。

```json
{
  "edits": [
    {"operation": "set_host", "key": "plex.example.com", "value": "10.10.10.32"},
    {"operation": "add_rule", "value": "DOMAIN,plex.example.com,DIRECT"}
  ]
}
```

`get_config_section` 支持 `summary`、`hosts`、`dns`、`rules`。返回的 SHA-256 对应生成视图时读取的完整 YAML。根据索引编辑时，可把它作为 `expected_sha256` 传给规则或 Fake-IP 编辑工具及批量预览，防止使用旧快照中的索引。Diff 从安全视图生成。隐藏字段和完整备份通过本机权限保护，备份恢复可能涉及安全视图以外的配置。请先用可信本机环境核对备份来源和内容，再由客户端取得用户的单独确认。

客户端取得用户授权后，用同一个变更 ID 调用 `validate_config_change` 和 `apply_config_change`。应用会在锁内重新核对预览哈希并执行配置校验。未配置 Mihomo 二进制时，原生校验返回 `skipped` 和原因，应用仍可继续。已配置的校验器必须通过且版本匹配。预览返回 `approval=local_required` 时还需要本机批准。大范围规则重构、可能中断网络的操作、清空配置和恢复备份须单独确认。应用后重新读取相关配置和运行状态，按实际验证结果报告。`apply_config_change` 返回 `committed`、`rolled_back` 或 `recovery_required`，并附上实际覆盖的验证结果。失败结果中的 `backup_id` 可用来追踪恢复材料。
