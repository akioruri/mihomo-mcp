import asyncio
import json
import os
import sys

import httpx
import pytest
from fastmcp import Client
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mihomo_mcp.api import Failure, MihomoAPI, segment
from mihomo_mcp.config import verify
from mihomo_mcp.mcp import create_server


class QuietStream(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b'{"type":"info","payload":"first'
        yield b' sample"}\n'
        await asyncio.sleep(10)


async def test_api_timeout_stream_limits_and_error_sanitization():
    def handler(request):
        assert request.headers["Authorization"] == "Bearer controller-secret"
        if request.url.path == "/logs":
            return httpx.Response(200, stream=QuietStream())
        return httpx.Response(401, text="do-not-leak-secret")

    api = MihomoAPI("http://test", "controller-secret", httpx.MockTransport(handler))
    async with api.client:
        assert await api.samples("logs", 0.05, 2) == [
            {"type": "info", "payload": "first sample"}
        ]
        with pytest.raises(Failure) as error:
            await api.get("version")
        assert error.value.code == "api_http_401"
        assert "do-not-leak-secret" not in str(error.value)


@pytest.mark.parametrize("name", ["../restart", "..", r"group\child", ""])
def test_api_path_invalid_names(name):
    with pytest.raises(Failure):
        segment(name)


async def test_mcp_tool_registration_and_runtime_contract(settings, config_bytes):
    calls = []

    def handler(request):
        assert request.headers["Authorization"] == "Bearer controller-secret"
        path = request.url.path
        calls.append((request.method, path))
        if path == "/version":
            return httpx.Response(200, json={"meta": True, "version": "v1.19.34"})
        if path == "/configs":
            return httpx.Response(
                200, json={"mixed-port": 7890, "secret": "api-body-secret"}
            )
        if path == "/memory":
            return httpx.Response(200, content=b'{"inuse":0}\n{"inuse":4096}\n')
        if path == "/traffic":
            return httpx.Response(200, content=b'{"up":24,"downTotal":98}\n')
        if path == "/logs":
            return httpx.Response(
                200,
                content=b'{"time":"10:00:01","level":"warn",'
                b'"message":"dns timeout user:password@resolver.test"}\n',
            )
        if path == "/dns/query":
            assert request.url.params == httpx.QueryParams(
                {"name": "plex.example.com", "type": "A"}
            )
            return httpx.Response(
                200,
                json={
                    "Status": 0,
                    "Answer": [
                        {
                            "type": 1,
                            "name": "plex.example.com.",
                            "TTL": 5,
                            "data": "10.10.10.32",
                        },
                        {
                            "type": 16,
                            "name": "plex.example.com.",
                            "data": "txt-credential",
                        },
                    ],
                },
            )
        if path == "/group/Auto":
            return httpx.Response(
                200, json={"type": "URLTest", "all": ["node 1", "subscription node"]}
            )
        if path == "/proxies/node 1/delay":
            assert request.url.params["url"] == settings.delay_test_url
            return httpx.Response(200, json={"delay": 16})
        if path == "/proxies/subscription node/delay":
            return httpx.Response(404)
        if path == "/providers/proxies":
            return httpx.Response(
                200,
                json={
                    "providers": {
                        "remote": {"proxies": [{"name": "subscription node"}]},
                    }
                },
            )
        if path == "/providers/proxies/remote/subscription node/healthcheck":
            assert request.url.params["url"] == settings.delay_test_url
            return httpx.Response(200, json={"delay": 42})
        if path == "/providers/rules":
            return httpx.Response(
                200,
                json={
                    "providers": {
                        "rules": {
                            "ruleCount": 9,
                            "url": "https://private.example/credential",
                        },
                    }
                },
            )
        if path in {"/cache/dns/flush", "/providers/rules/rules"}:
            return httpx.Response(204)
        pytest.fail(f"Unexpected request: {request.method} {path}")

    api = MihomoAPI(
        settings.mihomo_api_url, "controller-secret", httpx.MockTransport(handler)
    )

    class ReadOnlyStorage:
        async def read(self):
            return config_bytes

    async with Client(
        create_server(settings, api=api, storage=ReadOnlyStorage())
    ) as client:
        tool_names = {tool.name for tool in await client.list_tools()}
        assert len(tool_names) == 47
        assert {
            "set_host",
            "apply_config_change",
            "list_backups",
            "get_logs",
        } <= tool_names
        assert {"upgrade", "execute_command", "restart"}.isdisjoint(tool_names)

        async def call(name, arguments=None):
            return (await client.call_tool(name, arguments or {})).data

        assert (await call("check_api"))["reachable"]
        assert await call("get_runtime_config") == {"mixed-port": 7890}
        assert (await call("get_memory"))["inuse"] == 4096
        assert (await call("get_traffic"))["up"] == 24
        assert (await call("get_logs"))["events"] == [
            {"time": "10:00:01", "level": "warning", "category": "timeout"}
        ]
        result = await call("query_dns", {"name": "plex.example.com"})
        assert result["Answer"][0]["data"] == "10.10.10.32"
        assert result["Answer"][1]["data"] == "[已隐藏]"
        assert (await call("test_group_delay", {"name": "Auto"}))["samples"][0][
            "delay"
        ] == 16
        assert (await call("test_group_delay", {"name": "Auto"}))["samples"][1][
            "delay"
        ] == 42
        assert (
            await call(
                "test_proxy_delay",
                {
                    "name": "subscription node",
                    "provider_name": "remote",
                },
            )
        )["delay"] == 42
        assert (await call("update_rule_provider", {"name": "rules"}))["ruleCount"] == 9
        assert (await call("flush_dns_cache"))["status"] == "flushed"
        invalid = await client.call_tool(
            "apply_config_change",
            {
                "change_id": "invalid-value-must-not-appear",
            },
            raise_on_error=False,
        )
        assert invalid.is_error
        assert "invalid-value-must-not-appear" not in str(invalid.content)
        for edit in (
            {"operation": "set_controller", "value": "127.0.0.1:9090"},
            {
                "operation": "set_host",
                "key": "app.example.com",
                "value": "192.0.2.1",
                "path": "other.yaml",
            },
            {"operation": "set_host", "key": "app.example.com", "value": "bad host"},
        ):
            rejected = await client.call_tool(
                "preview_config_change", {"edits": [edit]}, raise_on_error=False
            )
            assert rejected.is_error or rejected.data["error"] == "invalid_edit"
    assert ("PUT", "/providers/rules/rules") in calls
    assert ("POST", "/cache/dns/flush") in calls


async def test_real_stdio_initialize_list_and_call(tmp_path):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("SMB_", "MIHOMO_", "ENABLE_", "DNS_"))
    }
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mihomo_mcp.mcp", "serve"],
        cwd=str(tmp_path),
        env=env,
    )
    async with (
        asyncio.timeout(10),
        stdio_client(parameters) as (read, write),
        ClientSession(read, write) as session,
    ):
        server = (await session.initialize()).serverInfo
        assert server.name == "mihomo-mcp"
        listing = await session.list_tools()
        assert len(listing.tools) == 47
        result = await session.call_tool("list_hosts", {})
        assert json.loads(result.content[0].text)["error"] == "smb_unconfigured"
        invalid = await session.call_tool(
            "apply_config_change", {"change_id": "sensitive-invalid"}
        )
        assert invalid.isError
        assert "sensitive-invalid" not in str(invalid.content)


async def test_verification_matches_runtime_rule_and_dns_addresses(
    settings, monkeypatch
):
    from mihomo_mcp import config

    settings.dns_probe_host = "10.10.10.1"
    settings.dns_expected_answers = {"nas.example.com": ["10.10.10.32"]}

    async def probe(_settings, name, family):
        assert family == 4 and name == "nas.example.com"
        return {"10.10.10.32"}

    monkeypatch.setattr(config, "probe_dns", probe)
    rows = [
        {"index": 0, "type": "Domain", "payload": "nas.example.com", "proxy": "DIRECT"}
    ]

    def handler(request):
        if request.url.path == "/rules":
            return httpx.Response(200, json={"rules": rows})
        return httpx.Response(200, json={"version": "v1.19.34"})

    api = MihomoAPI(settings.mihomo_api_url, "", httpx.MockTransport(handler))
    async with api.client:
        after = {
            "hosts": {"nas.example.com": "10.10.10.32"},
            "dns": {"enable": True},
            "rules": ["DOMAIN,nas.example.com,DIRECT"],
        }
        assert await verify(settings, api, {}, after) == {
            "controller": "passed",
            "hosts": "passed",
            "rules": "passed",
            "dns_policy": "probes_passed",
        }
        rows[0]["proxy"] = "PROXY"
        with pytest.raises(Failure) as error:
            await verify(settings, api, {}, after)
        assert error.value.code == "rule_verification"
