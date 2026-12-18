"""Mihomo REST 客户端及请求错误。"""

import asyncio
import json
from contextlib import asynccontextmanager
from urllib.parse import quote

import httpx


class Failure(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def segment(name: str) -> str:
    if (
        not name
        or name in {".", ".."}
        or "/" in name
        or chr(92) in name
        or len(name) > 512
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise Failure("invalid_name", "无效的 Mihomo 对象名称")
    return quote(name, safe="")


class MihomoAPI:
    def __init__(self, url: str, secret: str, transport=None):
        self.client = httpx.AsyncClient(
            base_url=url.rstrip("/") + "/",
            headers={"Authorization": f"Bearer {secret}"} if secret else {},
            timeout=httpx.Timeout(10, connect=3),
            trust_env=False,
            follow_redirects=False,
            transport=transport,
        )

    @asynccontextmanager
    async def stream(self, method: str, path: str, **kwargs):
        try:
            async with self.client.stream(
                method, path.lstrip("/"), **kwargs
            ) as response:
                if not response.is_success:
                    raise Failure(f"api_http_{response.status_code}", "Mihomo 请求失败")
                yield response
        except httpx.TimeoutException:
            raise Failure("api_timeout", "Mihomo 请求超时") from None
        except httpx.HTTPError:
            raise Failure("api_transport", "无法连接 Mihomo API") from None
        except ValueError, UnicodeError:
            raise Failure("api_response", "Mihomo 返回格式无效") from None

    async def request(
        self, method: str, path: str, *, expected_no_content=False, **kwargs
    ):
        async with self.stream(method, path, **kwargs) as response:
            if expected_no_content:
                if response.status_code != 204:
                    raise Failure("api_response", "Mihomo 未返回预期的 HTTP 204")
                return {}
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data.extend(chunk)
                if len(data) > 8 * 1024 * 1024:
                    raise Failure("api_size", "Mihomo 响应超过大小限制")
            return json.loads(data) if data else {}

    async def get(self, path: str, **kwargs):
        return await self.request("GET", path, **kwargs)

    async def samples(self, path: str, seconds: int, count: int, **params):
        samples = []
        try:
            async with asyncio.timeout(seconds):
                async with self.stream("GET", path, params=params) as response:
                    buffer = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=None):
                        buffer.extend(chunk)
                        if len(buffer) > 256 * 1024:
                            raise Failure("api_size", "Mihomo 流式响应超过大小限制")
                        while (index := buffer.find(b"\n")) >= 0:
                            line = bytes(buffer[:index]).strip()
                            del buffer[: index + 1]
                            if line:
                                samples.append(json.loads(line))
                                if len(samples) == count:
                                    return samples
        except TimeoutError:
            pass
        return samples

    async def reload(self, path: str):
        return await self.request(
            "PUT",
            "configs",
            expected_no_content=True,
            params={"force": "true"},
            json={"path": path, "payload": ""},
        )
