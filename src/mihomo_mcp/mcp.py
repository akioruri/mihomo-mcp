"""MCP 服务、工具注册和本机审批命令。"""

import argparse
import asyncio
import json
import logging
import re
from contextlib import asynccontextmanager
from functools import wraps
from typing import Annotated, Literal
from uuid import uuid4

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware
from pydantic import Field, ValidationError

from .api import Failure, MihomoAPI, segment
from .config import (
    Edit,
    Section,
    Settings,
    SMBStorage,
    State,
    Transactions,
    hide_known,
    ip,
    load,
    rule_warnings,
    sha,
    valid_domain,
    view,
)


def alias(value: str) -> str:
    if len(value) <= 128 and re.fullmatch(r"[\w .+()@|\-\u2600-\U0010ffff]+", value):
        return value
    return "[已隐藏]"


# 运行时工具

Name = Annotated[str, Field(min_length=1, max_length=512)]
Limit = Annotated[int, Field(ge=1, le=100)]
Timeout = Annotated[int, Field(ge=100, le=5000)]


def numbers(obj, *keys):
    return {key: obj[key] for key in keys if type(obj.get(key)) is int}


def label(value):
    return alias(value) if isinstance(value, str) else None


def flags(obj, *keys):
    return {key: obj[key] for key in keys if type(obj.get(key)) is bool}


def proxy(obj, name=None):
    if not isinstance(obj, dict):
        raise Failure("api_response", "Mihomo 代理响应格式无效")
    result: dict[str, object] = {
        "name": label(obj.get("name", name)),
        "type": label(obj.get("type")),
    }
    result.update(flags(obj, "alive", "udp", "xudp", "uot"))
    if "now" in obj:
        result["now"] = label(obj["now"])
    if isinstance(obj.get("all"), list):
        result["all"] = [label(value) for value in obj["all"]]
    if isinstance(obj.get("history"), list):
        result["history"] = [
            numbers(item, "delay")
            for item in obj["history"][-5:]
            if isinstance(item, dict)
        ]
    return result


def provider(obj, name=None):
    result: dict[str, object] = {
        "name": label(obj.get("name", name)),
        "type": label(obj.get("type")),
        "vehicleType": label(obj.get("vehicleType")),
        **numbers(obj, "ruleCount"),
    }
    if isinstance(obj.get("proxies"), list):
        result["proxies"] = [proxy(item) for item in obj["proxies"][:500]]
    if "behavior" in obj:
        result["behavior"] = label(obj["behavior"])
    return result


def register_runtime_tools(tool, api, settings):
    def allow_write():
        if not settings.enable_runtime_writes:
            raise Failure("runtime_writes_disabled", "运行时写入尚未启用")

    @tool
    async def get_version():
        """获取 Mihomo 版本。"""
        result = await api.get("version")
        return {"version": label(result.get("version")), **flags(result, "meta")}

    @tool
    async def check_api():
        """检查 Mihomo API 连通性及认证。"""
        result = await get_version()
        if not result.get("version"):
            raise Failure("api_response", "Mihomo 返回缺少版本")
        return {"reachable": True, **result}

    @tool
    async def get_runtime_config():
        """读取运行配置中的端口、模式和开关。"""
        result = await api.get("configs")
        output = numbers(
            result, "port", "socks-port", "mixed-port", "redir-port", "tproxy-port"
        )
        output.update(flags(result, "allow-lan", "ipv6"))
        for key, allowed in (
            ("mode", {"rule", "global", "direct"}),
            ("log-level", {"silent", "error", "warning", "info", "debug"}),
        ):
            if isinstance(result.get(key), str) and result[key] in allowed:
                output[key] = result[key]
        if isinstance(result.get("tun"), dict):
            output["tun"] = flags(
                result["tun"], "enable", "auto-route", "auto-detect-interface"
            )
        return output

    async def snapshot(path, keys, sample_count=1):
        samples = await api.samples(path, 4, sample_count)
        if len(samples) < sample_count:
            raise Failure("sample_timeout", "采集窗口内未收到样本")
        return numbers(samples[-1], *keys)

    @tool
    async def get_traffic():
        """获取一条实时流量样本，单位为字节和字节每秒。"""
        return await snapshot("traffic", ("up", "down", "upTotal", "downTotal"))

    @tool
    async def get_memory():
        """获取一条内存使用样本，单位为字节。"""
        return await snapshot("memory", ("inuse", "oslimit"), sample_count=2)

    @tool
    async def get_logs(
        seconds: Annotated[int, Field(ge=1, le=10)] = 3,
        limit: Limit = 25,
        level: Literal["debug", "info", "warning", "error"] = "info",
    ):
        """在限定时间内读取实时日志事件的时间、级别和已知诊断类别。"""
        result = []
        for item in await api.samples(
            "logs", seconds, limit, level=level, format="structured"
        ):
            stamp = item.get("time", "")
            severity = item.get("level", item.get("type", ""))
            if severity == "warn":
                severity = "warning"
            message = item.get("message", item.get("payload", ""))
            category = next(
                (
                    name
                    for pattern, name in (
                        ("timeout", "timeout"),
                        ("dns", "dns"),
                        ("provider", "provider"),
                        ("connection refused", "connection_refused"),
                        ("configuration", "configuration"),
                    )
                    if isinstance(message, str) and pattern in message.lower()
                ),
                "other",
            )
            result.append(
                {
                    "time": stamp
                    if isinstance(stamp, str)
                    and re.fullmatch(r"[0-9]{2}:[0-9]{2}:[0-9]{2}", stamp)
                    else None,
                    "level": severity
                    if severity in ("debug", "info", "warning", "error")
                    else None,
                    "category": category,
                }
            )
        return {"events": result, "window_seconds": seconds, "limit": limit}

    @tool
    async def get_connections(
        limit: Limit = 50, offset: Annotated[int, Field(ge=0)] = 0
    ):
        """读取当前连接摘要和流量累计量。"""
        result = await api.get("connections")
        if (
            not isinstance(result.get("connections"), list)
            and result.get("connections") is not None
        ):
            raise Failure("api_response", "Mihomo 连接响应格式无效")
        connections = result.get("connections") or []
        entries = []
        for item in connections[offset : offset + limit]:
            meta = item.get("metadata", {})
            entry = numbers(item, "upload", "download")
            entry["id"] = label(item.get("id"))
            entry["chains"] = [label(chain) for chain in item.get("chains", [])]
            entry["metadata"] = {
                key: ip(meta.get(key)) for key in ("sourceIP", "destinationIP")
            }
            entry["metadata"]["network"] = label(meta.get("network"))
            entries.append(entry)
        totals = numbers(result, "downloadTotal", "uploadTotal", "memory")
        return {"total": len(connections), "connections": entries, **totals}

    @tool
    async def get_proxies(limit: Limit = 100, offset: Annotated[int, Field(ge=0)] = 0):
        """列出 Mihomo 代理节点和组的摘要。"""
        entries = (await api.get("proxies"))["proxies"]
        names = sorted(entries)
        return {
            "total": len(names),
            "proxies": [
                proxy(entries[name], name) for name in names[offset : offset + limit]
            ],
        }

    @tool
    async def get_proxy_groups():
        """列出 Mihomo 策略组及其当前选择。"""
        data = await api.get("group")
        return {"groups": [proxy(item) for item in data.get("proxies") or []]}

    @tool
    async def get_proxy_group(name: Name):
        """读取指定策略组及其当前选择。"""
        return proxy(await api.get(f"group/{segment(name)}"))

    async def delay(name, timeout, provider_name=None):
        node = segment(name)
        if provider_name is None:
            path = f"proxies/{node}/delay"
        else:
            path = f"providers/proxies/{segment(provider_name)}/{node}/healthcheck"
        return numbers(
            await api.get(
                path, params={"url": settings.delay_test_url, "timeout": timeout}
            ),
            "delay",
        )

    @tool
    async def test_proxy_delay(
        name: Name, timeout_ms: Timeout = 3000, provider_name: Name | None = None
    ):
        """测试指定节点延迟，支持使用 Provider 名定位订阅节点。"""
        return await delay(name, timeout_ms, provider_name)

    @tool
    async def test_group_delay(
        name: Name,
        timeout_ms: Timeout = 3000,
        limit: Limit = 20,
        offset: Annotated[int, Field(ge=0)] = 0,
    ):
        """测试策略组延迟，保留非 Selector 策略组原有选择。"""
        path = f"group/{segment(name)}"
        group = await api.get(path)
        names = group.get("all") or []
        selected = names[offset : offset + limit]
        if group.get("type") == "Selector" and offset == 0 and len(names) <= limit:
            result = await api.get(
                f"{path}/delay",
                params={
                    "url": settings.delay_test_url,
                    "timeout": timeout_ms,
                },
            )
            return {
                "total": len(names),
                "delays": {
                    label(key): value
                    for key, value in result.items()
                    if type(value) is int
                },
            }
        concurrency = asyncio.Semaphore(8)
        provider_task = None

        async def providers_by_node():
            result = (await api.get("providers/proxies"))["providers"]
            index = {}
            for provider_name, details in result.items():
                for item in details.get("proxies") or []:
                    index.setdefault(item.get("name"), set()).add(provider_name)
            return index

        async def sample(node):
            nonlocal provider_task
            try:
                async with concurrency:
                    try:
                        result = await delay(node, timeout_ms)
                    except Failure as error:
                        if error.code != "api_http_404":
                            raise
                        if provider_task is None:
                            provider_task = asyncio.create_task(providers_by_node())
                        candidates = (await provider_task).get(node, ())
                        if len(candidates) != 1:
                            raise Failure(
                                "provider_lookup", "无法唯一定位订阅节点的 Provider"
                            ) from None
                        result = await delay(node, timeout_ms, next(iter(candidates)))
                    return {"name": label(node), **result}
            except Failure as error:
                return {"name": label(node), "error": error.code}

        return {
            "total": len(names),
            "samples": await asyncio.gather(*map(sample, selected)),
        }

    select_lock = asyncio.Lock()

    @tool
    async def select_proxy(group: Name, node: Name):
        """切换 Selector 并检查当前选择。"""
        allow_write()
        path = f"proxies/{segment(group)}"
        async with select_lock:
            current = await api.get(f"group/{segment(group)}")
            if current.get("type") != "Selector" or node not in current.get("all", []):
                raise Failure("invalid_selection", "节点不属于指定的 Selector 策略组")
            await api.request(
                "PUT", path, json={"name": node}, expected_no_content=True
            )
            result = await api.get(f"group/{segment(group)}")
            if result.get("now") != node:
                raise Failure("selection_unverified", "未能验证策略组当前选择")
            return proxy(result)

    async def get_providers(kind, limit, offset):
        items = (await api.get(f"providers/{kind}"))["providers"]
        names = sorted(items)
        return {
            "total": len(names),
            "providers": [
                provider(items[name], name) for name in names[offset : offset + limit]
            ],
        }

    @tool
    async def get_proxy_providers(
        limit: Limit = 100, offset: Annotated[int, Field(ge=0)] = 0
    ):
        """列出代理 Provider。"""
        return await get_providers("proxies", limit, offset)

    @tool
    async def get_proxy_provider(name: Name):
        """查看指定代理 Provider。"""
        return provider(await api.get(f"providers/proxies/{segment(name)}"), name)

    @tool
    async def update_proxy_provider(name: Name):
        """更新指定代理 Provider 并读取摘要。"""
        allow_write()
        await api.request(
            "PUT", f"providers/proxies/{segment(name)}", expected_no_content=True
        )
        return await get_proxy_provider(name)

    @tool
    async def healthcheck_proxy_provider(name: Name):
        """执行代理 Provider 健康检查并读取节点摘要。"""
        allow_write()
        await api.request(
            "GET",
            f"providers/proxies/{segment(name)}/healthcheck",
            expected_no_content=True,
        )
        return await get_proxy_provider(name)

    @tool
    async def get_rule_providers(
        limit: Limit = 100, offset: Annotated[int, Field(ge=0)] = 0
    ):
        """列出规则 Provider。"""
        return await get_providers("rules", limit, offset)

    @tool
    async def get_rule_provider(name: Name):
        """查看指定规则 Provider。"""
        items = (await api.get("providers/rules"))["providers"]
        if name not in items:
            raise Failure("provider_missing", "规则 Provider 不存在")
        return provider(items[name], name)

    @tool
    async def update_rule_provider(name: Name):
        """更新指定 Rule Provider 并刷新列表摘要。"""
        allow_write()
        await api.request(
            "PUT", f"providers/rules/{segment(name)}", expected_no_content=True
        )
        items = (await api.get("providers/rules"))["providers"]
        if name not in items:
            raise Failure("provider_unverified", "更新后未查到指定 Rule Provider")
        return provider(items[name], name)

    @tool
    async def get_runtime_rules(
        limit: Limit = 100, offset: Annotated[int, Field(ge=0)] = 0
    ):
        """分页返回当前活动规则。"""
        items = (await api.get("rules"))["rules"]
        return {
            "total": len(items),
            "rules": [
                {
                    **numbers(item, "index", "size"),
                    "type": label(item.get("type")),
                    "proxy": label(item.get("proxy")),
                    "payload": label(item.get("payload")),
                }
                for item in items[offset : offset + limit]
            ],
        }

    @tool
    async def query_dns(
        name: Annotated[str, Field(min_length=1, max_length=253)],
        record_type: Literal[
            "A",
            "AAAA",
            "CNAME",
            "MX",
            "NS",
            "PTR",
            "TXT",
            "SOA",
            "SRV",
            "CAA",
            "HTTPS",
            "SVCB",
        ] = "A",
    ):
        """通过 Mihomo REST API 查询 DNS，隐藏可能包含敏感内容的记录文本。"""
        if not valid_domain(name):
            raise Failure("invalid_domain", "需要有效的 DNS 名称")
        result = await api.get("dns/query", params={"name": name, "type": record_type})
        output = numbers(result, "Status")
        output.update(flags(result, "TC", "RD", "RA", "AD", "CD"))
        for section in ("Answer", "Authority", "Additional"):
            output[section] = []
            for item in result.get(section, [])[:100]:
                rr_type = item.get("type")
                value = item.get("data")
                if rr_type in (1, 28):
                    value = ip(value)
                elif rr_type not in (2, 5, 12) or not valid_domain(value):
                    value = "[已隐藏]"
                output[section].append(
                    {
                        **numbers(item, "type", "TTL"),
                        "name": label(item.get("name")),
                        "data": value,
                    }
                )
        return output

    @tool
    async def flush_dns_cache():
        """清除 Mihomo DNS 缓存。"""
        allow_write()
        await api.request("POST", "cache/dns/flush", expected_no_content=True)
        return {"status": "flushed"}


# 持久化配置工具

ChangeID = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
ConfigSHA = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Value = Annotated[str, Field(min_length=1, max_length=2048)]
Values = Annotated[list[Value], Field(min_length=1, max_length=32)]
Key = Annotated[str, Field(min_length=1, max_length=512)]
Index = Annotated[int, Field(ge=0)]


def register_config_tools(tool, storage, transactions):
    @tool
    async def get_config_section(section: Section = "summary"):
        """读取预设 YAML 配置的授权节点或摘要。"""
        content = await storage.read()
        return {
            "section": section,
            "value": view(load(content), section),
            "sha256": sha(content),
        }

    @tool
    async def get_dns_config():
        """读取持久化 DNS 配置。"""
        return await get_config_section("dns")

    @tool
    async def list_hosts():
        """列出持久化 Hosts 记录。"""
        return await get_config_section("hosts")

    @tool
    async def list_rules():
        """列出按原顺序排列的持久化规则及其索引。"""
        return await get_config_section("rules")

    @tool
    async def check_rule_conflicts():
        """检查重复规则、MATCH 遮挡和可判定的域名规则冲突。"""
        data = load(await storage.read())
        return {"warnings": rule_warnings(data.get("rules", []))}

    @tool
    async def preview_config_change(
        edits: Annotated[list[Edit], Field(min_length=1, max_length=32)],
        expected_sha256: ConfigSHA | None = None,
    ):
        """生成一组有序编辑的脱敏预览和变更 ID。"""
        return await transactions.preview(edits, expected_sha256=expected_sha256)

    async def preview(operation, expected_sha256=None, **kwargs):
        return await transactions.preview(
            [Edit(operation=operation, **kwargs)], expected_sha256=expected_sha256
        )

    @tool
    async def set_host(domain: Key, value: Value | Values):
        """预览新增或更新 Hosts 记录。"""
        return await preview("set_host", key=domain, value=value)

    @tool
    async def remove_host(domain: Key):
        """预览删除 Hosts 记录。"""
        return await preview("remove_host", key=domain)

    @tool
    async def set_nameserver_policy(pattern: Key, nameservers: Value | Values):
        """预览新增或更新 Nameserver Policy。"""
        return await preview("set_nameserver_policy", key=pattern, value=nameservers)

    @tool
    async def remove_nameserver_policy(pattern: Key):
        """预览删除 Nameserver Policy。"""
        return await preview("remove_nameserver_policy", key=pattern)

    @tool
    async def add_fake_ip_filter(
        value: Value,
        position: Index | None = None,
        expected_sha256: ConfigSHA | None = None,
    ):
        """预览插入 Fake-IP Filter。"""
        return await preview(
            "add_fake_ip_filter", expected_sha256, value=value, position=position
        )

    @tool
    async def update_fake_ip_filter(
        index: Index, value: Value, expected_sha256: ConfigSHA | None = None
    ):
        """预览按索引替换 Fake-IP Filter。"""
        return await preview(
            "update_fake_ip_filter", expected_sha256, index=index, value=value
        )

    @tool
    async def remove_fake_ip_filter(
        index: Index, expected_sha256: ConfigSHA | None = None
    ):
        """预览按索引删除 Fake-IP Filter。"""
        return await preview("remove_fake_ip_filter", expected_sha256, index=index)

    @tool
    async def add_rule(
        rule: Value,
        position: Index | None = None,
        expected_sha256: ConfigSHA | None = None,
    ):
        """预览插入规则，默认在首个 MATCH 前。"""
        return await preview("add_rule", expected_sha256, value=rule, position=position)

    @tool
    async def update_rule(
        index: Index, rule: Value, expected_sha256: ConfigSHA | None = None
    ):
        """预览按索引替换规则。"""
        return await preview("update_rule", expected_sha256, index=index, value=rule)

    @tool
    async def remove_rule(index: Index, expected_sha256: ConfigSHA | None = None):
        """预览按索引删除规则。"""
        return await preview("remove_rule", expected_sha256, index=index)

    @tool
    async def move_rule(
        index: Index, position: Index, expected_sha256: ConfigSHA | None = None
    ):
        """预览移动规则到指定最终索引。"""
        return await preview(
            "move_rule", expected_sha256, index=index, position=position
        )

    @tool
    async def validate_config():
        """校验当前配置的 YAML 结构，并运行已配置的 Mihomo 原生校验。"""
        with transactions.state.lock():
            content = await storage.read()
            load(content)
            return {
                "sha256": sha(content),
                "yaml": "passed",
                "native": await transactions.validator.validate(content),
            }

    @tool
    async def validate_config_change(change_id: ChangeID):
        """验证预览绑定和 YAML 结构，并运行已配置的 Mihomo 原生校验。"""
        return await transactions.validate(change_id)

    @tool
    async def apply_config_change(change_id: ChangeID):
        """应用已获用户授权的预览变更，重新校验并返回重载后的验证结果。"""
        return await transactions.apply(change_id)

    @tool
    async def list_backups():
        """列出当前部署目标的备份元数据。"""
        return {"backups": transactions.state.list_backups()}

    @tool
    async def restore_config(backup_id: ChangeID):
        """生成历史备份恢复预览。经用户单独确认后调用应用工具。"""
        return await transactions.preview(restore=backup_id)

    @tool
    async def get_transaction_status():
        """读取最近事务阶段及备份 ID。"""
        return transactions.state.status()

    @tool
    async def create_backup():
        """为所属目标创建当前配置的字节级本机备份。"""
        if not transactions.settings.enable_config_writes:
            raise Failure("writes_disabled", "持久化写入尚未启用")
        with transactions.state.lock():
            backup_id = uuid4().hex
            transactions.state.backup(backup_id, await storage.read())
        return {"backup_id": backup_id}


# MCP 服务


class SafeValidationErrors(Middleware):
    async def on_call_tool(self, context, call_next):
        try:
            return await call_next(context)
        except ValidationError:
            raise ToolError("工具参数无效，请检查工具参数定义") from None


def create_server(settings=None, *, storage=None, api=None, validator=None):
    settings = settings or Settings()
    secrets = (
        settings.mihomo_api_secret.get_secret_value(),
        settings.smb_password.get_secret_value(),
    )
    api = api or MihomoAPI(settings.mihomo_api_url, secrets[0])
    storage = storage or SMBStorage(settings)
    transactions = Transactions(settings, storage, api, secrets, validator=validator)

    @asynccontextmanager
    async def lifespan(_server):
        try:
            yield
        finally:
            if transactions.tasks:
                await asyncio.gather(*transactions.tasks, return_exceptions=True)
            await api.client.aclose()

    server = FastMCP(
        "mihomo-mcp",
        lifespan=lifespan,
        mask_error_details=True,
        strict_input_validation=False,
        middleware=[SafeValidationErrors()],
        instructions=(
            "管理 Mihomo。持久化修改先预览，再校验并应用同一变更 ID。"
            "用户明确要求的具体修改已获授权。助手提出的修改须先征得用户同意。"
            "大范围规则重构、可能中断网络的修改、清空配置和备份恢复须单独确认。"
            "预览要求本机审批时，等待管理员批准。应用后核对返回的事务及验证结果，"
            "并按变更类型重新读取配置和运行状态。仅对实际验证通过的项目报告已生效。"
        ),
    )

    def tool(function):
        @wraps(function)
        async def wrapped(*args, **kwargs):
            try:
                return hide_known(await function(*args, **kwargs), secrets)
            except Failure as error:
                return {"error": error.code, "message": str(error)}
            except Exception:  # noqa: BLE001 - sanitize unexpected backend failures
                return {
                    "error": "operation_failed",
                    "message": "操作失败，请检查部署和事务状态",
                }

        server.tool(
            wrapped,
            annotations={
                "readOnlyHint": function.__name__
                not in {
                    "select_proxy",
                    "update_proxy_provider",
                    "update_rule_provider",
                    "healthcheck_proxy_provider",
                    "flush_dns_cache",
                    "apply_config_change",
                    "test_proxy_delay",
                    "test_group_delay",
                    "create_backup",
                    "preview_config_change",
                    "restore_config",
                    "set_host",
                    "remove_host",
                    "set_nameserver_policy",
                    "remove_nameserver_policy",
                    "add_fake_ip_filter",
                    "update_fake_ip_filter",
                    "remove_fake_ip_filter",
                    "add_rule",
                    "update_rule",
                    "remove_rule",
                    "move_rule",
                },
                "openWorldHint": True,
            },
        )
        return function

    register_runtime_tools(tool, api, settings)
    register_config_tools(tool, storage, transactions)
    return server


# 本机命令


def local_command(args, settings):
    if args.command == "probe-smb":
        from .smb_probe import probe_smb

        report = probe_smb(settings)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        if any(step["status"] == "failed" for step in report["steps"].values()):
            raise Failure("smb_probe_failed", "部分 SMB 探测或清理步骤失败")
        return
    state = State(settings)
    if args.command == "status":
        print(json.dumps(state.status(), ensure_ascii=False, indent=2))
        return
    if args.command == "approve":
        _, entry = state.preview(args.change_id)
        print(json.dumps(entry["preview"], ensure_ascii=False, indent=2))
        if input("核对脱敏预览后，输入完整变更 ID 批准\n> ") != args.change_id:
            raise Failure("approval_cancelled", "批准已取消")
        with state.lock():
            path, current = state.preview(args.change_id)
            if current["candidate_sha256"] != entry["candidate_sha256"]:
                raise Failure("candidate_changed", "候选内容与预览不一致")
            state.write_json(path, {**current, "approved": True})
        print("变更已批准")
        return
    if input("完成独立恢复并核对运行状态后，输入完整变更 ID\n> ") != args.change_id:
        raise Failure("recovery_cancelled", "恢复确认已取消")
    with state.lock():
        journal = state.status()
        if journal.get("change_id") != args.change_id or journal.get("phase") not in {
            "writing",
            "reloading",
            "recovery_required",
        }:
            raise Failure("journal_mismatch", "当前没有匹配的待处理事务")
        state.journal(args.change_id, "operator_resolved")
    print("已记录管理员恢复确认")


def main():
    parser = argparse.ArgumentParser(prog="mihomo-mcp", description="Mihomo MCP 服务")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("serve", help="启动 stdio MCP 服务")
    commands.add_parser("status", help="查看本机事务状态")
    commands.add_parser("probe-smb", help="探测授权目录内独立测试文件的 SMB 操作")
    for command, description in (
        ("approve", "批准预览"),
        ("resolve", "确认独立恢复已完成"),
    ):
        commands.add_parser(command, help=description).add_argument("change_id")
    args = parser.parse_args()
    # Third-party exceptions may carry request URLs, YAML or credential material.
    logging.disable(logging.CRITICAL)
    try:
        settings = Settings()
        if args.command in {None, "serve"}:
            create_server(settings).run(transport="stdio", show_banner=False)
        else:
            local_command(args, settings)
    except Failure as error:
        parser.exit(1, f"{error.code}：{error}\n")
    except EOFError, KeyboardInterrupt:
        parser.exit(1, "操作已停止\n")
    except Exception:  # noqa: BLE001 - CLI credential boundary
        parser.exit(1, "无法完成操作，请检查本地配置和权限\n")


if __name__ == "__main__":
    main()
