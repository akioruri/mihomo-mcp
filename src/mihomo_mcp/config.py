"""SMB 配置读写、YAML 编辑及事务。"""

import asyncio
import fcntl
import hashlib
import io
import ipaddress
import json
import os
import re
import stat
import tempfile
import time
from collections import Counter
from collections.abc import Mapping
from contextlib import contextmanager
from difflib import unified_diff
from ipaddress import IPv4Address, IPv6Address
from math import isnan
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import uuid4

import dns.asyncquery
import dns.exception
import dns.message
import dns.rcode
import smbclient
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, TaggedScalar
from ruamel.yaml.nodes import MappingNode, SequenceNode
from smbprotocol.exceptions import SMBOSError, SMBResponseException

from .api import Failure


def relative_parts(value: str) -> list[str]:
    parts = value.replace(chr(92), "/").split("/")
    if any(
        part in {"", ".", ".."}
        or part.endswith((".", " "))
        or re.search(r'[\x00-\x1f:*?"<>|]', part)
        for part in parts
    ):
        raise ValueError("无效的相对路径")
    return parts


def service_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("服务 URL 须为无凭据及查询参数的 HTTP(S) 地址")
    return value


def hide_known(value, secrets: tuple[str, ...]):
    if isinstance(value, str):
        return (
            "[已隐藏]"
            if any(secret and secret in value for secret in secrets)
            else value
        )
    if isinstance(value, list):
        return [hide_known(item, secrets) for item in value]
    if isinstance(value, dict):
        return {
            hide_known(key, secrets): hide_known(item, secrets)
            for key, item in value.items()
        }
    return value


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", extra="ignore", hide_input_in_errors=True
    )

    mihomo_api_url: str = "http://127.0.0.1:9090"
    mihomo_api_secret: SecretStr = SecretStr("")
    smb_host: str = ""
    smb_share: str = ""
    smb_username: str = ""
    smb_password: SecretStr = SecretStr("")
    smb_config_path: str = ""
    smb_encrypt: bool = True
    mihomo_remote_config_path: str = ""
    mihomo_validator: Path | None = None
    mihomo_validator_home: Path | None = None
    dns_probe_host: str = ""
    dns_probe_port: Annotated[int, Field(ge=1, le=65535)] = 1053
    dns_expected_answers: dict[str, list[IPv4Address | IPv6Address]] = Field(
        default_factory=dict
    )
    delay_test_url: str = "https://www.gstatic.com/generate_204"
    backup_dir: Path = Path(".mihomo-state/backups")
    state_dir: Path = Path(".mihomo-state")
    enable_config_writes: bool = False
    require_local_config_approval: bool = False
    enable_runtime_writes: bool = False

    @field_validator("mihomo_api_url", "delay_test_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return service_url(value)

    @field_validator("smb_host", "smb_share")
    @classmethod
    def validate_component(cls, value: str) -> str:
        if value and len(relative_parts(value)) != 1:
            raise ValueError("无效的 SMB 主机或共享名")
        return value

    @field_validator("smb_config_path")
    @classmethod
    def validate_smb_path(cls, value: str) -> str:
        if value:
            relative_parts(value)
        return value

    @field_validator("mihomo_remote_config_path")
    @classmethod
    def validate_container_path(cls, value: str) -> str:
        if value and (
            not PurePosixPath(value).is_absolute()
            or value.startswith("//")
            or ".." in PurePosixPath(value).parts
            or any(ord(char) < 32 for char in value)
        ):
            raise ValueError("容器内配置须使用绝对路径")
        return value


# SMB 文件访问

MAX_CONFIG = 8 * 1024 * 1024


def smb_error_details(step, error):
    details = {"step": step, "exception_type": type(error).__name__}
    if isinstance(error, OSError) and isinstance(error.errno, int):
        details["errno"] = error.errno
    if isinstance(error, SMBOSError):
        details["ntstatus"] = f"0x{error.ntstatus:08X}"
    elif isinstance(error, SMBResponseException):
        details["ntstatus"] = f"0x{error.status:08X}"
    if isinstance(error, Failure):
        details["error"] = error.code
    return details


class SMBReplaceFailure(Failure):
    def __init__(self, step, error):
        super().__init__("smb_replace", "SMB 替换结果未知")
        self.details = smb_error_details(step, error)


class SMBStorage:
    def __init__(self, settings):
        self.settings = settings

    def _path(self):
        settings = self.settings
        if not all((settings.smb_host, settings.smb_share, settings.smb_config_path)):
            raise Failure("smb_unconfigured", "尚未配置 SMB 文件访问")
        root = chr(92) * 2 + settings.smb_host + chr(92) + settings.smb_share
        return PureWindowsPath(root, *relative_parts(settings.smb_config_path))

    def _session(self):
        settings = self.settings
        smbclient.register_session(
            settings.smb_host,
            username=settings.smb_username,
            password=settings.smb_password.get_secret_value(),
            encrypt=settings.smb_encrypt,
            connection_timeout=5,
            require_signing=True,
        )

    @staticmethod
    def _checked(path, *, include_leaf=True):
        # Refuse symlinks and other reparse points within the configured share.
        candidates = (
            [*reversed(path.parents), path]
            if include_leaf
            else list(reversed(path.parents))
        )
        for item in candidates:
            if item == PureWindowsPath(path.anchor):
                continue
            info = smbclient.lstat(str(item))
            if info.st_file_attributes & 0x400:
                raise Failure("smb_reparse", "SMB 配置位置包含重解析点")

    def _read(self):
        path = self._path()
        self._session()
        self._checked(path)
        return self._read_file(path)

    @staticmethod
    def _read_file(path):
        with smbclient.open_file(str(path), mode="rb", share_access="r") as handle:
            data = handle.read(MAX_CONFIG + 1)
        if len(data) > MAX_CONFIG:
            raise Failure("config_size", "配置文件超过大小限制")
        return data

    @staticmethod
    def _temp_path(path, change_id):
        return path.with_name(f".mihomo-mcp-{change_id}.tmp")

    def _replace(self, contents, expected, change_id):
        step = "resolve_path"
        created = False
        try:
            path = self._path()
            temp = self._temp_path(path, change_id)
            step = "connect"
            self._session()
            step = "check_target"
            self._checked(path)
            step = "create_temp"
            with smbclient.open_file(str(temp), mode="xb") as handle:
                created = True
                step = "write_temp"
                handle.write(contents)
                handle.flush()
                step = "close_temp"
            step = "verify_temp"
            if self._read_file(temp) != contents:
                raise Failure("smb_verify", "SMB 临时文件读回校验失败")
            step = "recheck_target"
            self._checked(path)
            step = "read_target"
            if self._read_file(path) != expected:
                raise Failure("conflict", "配置已由其他程序修改")
            step = "replace_target"
            smbclient.replace(str(temp), str(path))
            created = False
        except Failure:
            raise
        except Exception as error:  # noqa: BLE001 - do not expose SMB exception messages
            raise SMBReplaceFailure(step, error) from None
        finally:
            if created:
                try:
                    smbclient.remove(str(temp))
                except OSError:
                    pass

    async def read(self):
        try:
            return await asyncio.to_thread(self._read)
        except Failure:
            raise
        except Exception:  # noqa: BLE001 - SMB errors can expose connection data
            raise Failure("smb_read", "无法读取授权的 SMB 配置文件") from None

    async def replace(self, contents, expected, change_id):
        try:
            await asyncio.to_thread(self._replace, contents, expected, change_id)
        except Failure:
            raise
        except Exception:  # noqa: BLE001 - SMB errors can expose connection data
            raise Failure("smb_replace", "SMB 替换结果未知") from None


# YAML 编辑与预览

Section = Literal["hosts", "dns", "rules", "summary"]
Operation = Literal[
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
]


class Edit(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    operation: Operation
    key: Annotated[str, Field(max_length=512)] | None = None
    value: (
        Annotated[str, Field(max_length=2048)]
        | list[Annotated[str, Field(min_length=1, max_length=2048)]]
        | None
    ) = Field(None, max_length=2048)
    index: Annotated[int, Field(ge=0)] | None = None
    position: Annotated[int, Field(ge=0)] | None = None


def sha(contents):
    return hashlib.sha256(contents).hexdigest()


def yaml_handler():
    yaml = YAML(typ="rt")
    yaml.preserve_quotes = True
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.allow_duplicate_keys = False
    return yaml


def load(contents):
    try:
        data = yaml_handler().load(contents.decode("utf-8"))
        if not isinstance(data, Mapping) or not all(
            isinstance(key, str) for key in data
        ):
            raise ValueError
        for key in ("hosts", "proxy-providers", "rule-providers"):
            if key in data and not isinstance(data[key], Mapping):
                raise ValueError
        if "rules" in data and (
            not isinstance(data["rules"], list)
            or not all(isinstance(rule, str) for rule in data["rules"])
        ):
            raise ValueError
        dns = data.get("dns", {})
        if not isinstance(dns, Mapping):
            raise TypeError
        if "nameserver-policy" in dns and not isinstance(
            dns["nameserver-policy"], Mapping
        ):
            raise ValueError
        if "fake-ip-filter" in dns and (
            not isinstance(dns["fake-ip-filter"], list)
            or not all(isinstance(item, str) for item in dns["fake-ip-filter"])
        ):
            raise ValueError
        check_yaml_graph(data)
        return data
    except Exception:  # noqa: BLE001 - YAML library errors can expose source text
        raise Failure("invalid_yaml", "配置须为结构有效的单份 YAML 映射") from None


def check_yaml_graph(data):
    visiting = set()
    completed = set()

    def visit(node, depth):
        if not isinstance(node, (Mapping, list)):
            return
        key = id(node)
        if depth > 48 or key in visiting:
            raise ValueError
        if key in completed:
            return
        visiting.add(key)
        children = node.values() if isinstance(node, Mapping) else node
        for child in children:
            visit(child, depth + 1)
        visiting.remove(key)
        completed.add(key)

    visit(data, 0)


def dump(data):
    stream = io.StringIO()
    yaml_handler().dump(data, stream)
    return stream.getvalue().encode()


def valid_domain(value, *, pattern=False):
    if not isinstance(value, str) or len(value) > 253:
        return False
    value = value.rstrip(".")
    if pattern:
        value = value.removeprefix("+.").removeprefix("*.").removeprefix(".")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return bool(re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", value, flags=re.ASCII))


def ip(value):
    try:
        if not isinstance(value, str) or "%" in value:
            return None
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def safe_host(value):
    if isinstance(value, list):
        return [
            safe_host(item) if isinstance(item, str) else "[已隐藏]" for item in value
        ]
    return ip(value) or (value if valid_domain(value) else "[已隐藏]")


def safe_rule(value):
    if (
        isinstance(value, str)
        and len(value) <= 512
        and "://" not in value
        and re.fullmatch(r"[\w .,+*/:()!&|^\$\-]+", value)
    ):
        return value
    return "[已隐藏]"


def dns_pattern(value):
    if valid_domain(value, pattern=True) or value == "*":
        return value
    if isinstance(value, str) and re.fullmatch(
        r"(?:rule-set|geosite):[\w.,-]{1,200}", value
    ):
        return value
    return "[已隐藏]"


def safe_resolver(value):
    if isinstance(value, list):
        return [
            safe_resolver(item) if isinstance(item, str) else "[已隐藏]"
            for item in value
        ]
    return ip(value) or ("system" if value == "system" else "[已隐藏]")


DNS_LISTS = (
    "nameserver",
    "fallback",
    "default-nameserver",
    "direct-nameserver",
    "proxy-server-nameserver",
)


def view(data, section):
    if section == "hosts":
        return {
            key: safe_host(value)
            for key, value in data.get("hosts", {}).items()
            if valid_domain(key, pattern=True) or key == "*"
        }
    if section == "rules":
        return [safe_rule(rule) for rule in data.get("rules", [])]
    if section == "dns":
        dns = data.get("dns", {})
        output = {
            key: dns[key]
            for key in (
                "enable",
                "use-hosts",
                "use-system-hosts",
                "ipv6",
                "respect-rules",
            )
            if isinstance(dns.get(key), bool)
        }
        for key, allowed in (
            ("enhanced-mode", ("redir-host", "fake-ip")),
            ("fake-ip-filter-mode", ("blacklist", "whitelist", "rule")),
        ):
            if dns.get(key) in allowed:
                output[key] = dns[key]
        for key in DNS_LISTS:
            if key in dns:
                output[key] = safe_resolver(dns[key])
        if "nameserver-policy" in dns:
            output["nameserver-policy"] = {
                dns_pattern(key): safe_resolver(value)
                for key, value in dns["nameserver-policy"].items()
            }
        if "fake-ip-filter" in dns:
            project = (
                safe_rule if dns.get("fake-ip-filter-mode") == "rule" else dns_pattern
            )
            output["fake-ip-filter"] = [project(item) for item in dns["fake-ip-filter"]]
        return output
    return {
        "hosts": len(data.get("hosts", {})),
        "rules": len(data.get("rules", [])),
        "proxy_providers": len(data.get("proxy-providers", {})),
        "rule_providers": len(data.get("rule-providers", {})),
        "dns": "dns" in data,
    }


def fingerprint_views(data, secrets):
    return hide_known(
        {key: view(data, key) for key in ("hosts", "dns", "rules", "summary")}, secrets
    )


def diff(before, after, secrets):
    def lines(data):
        return json.dumps(
            fingerprint_views(data, secrets), ensure_ascii=False, indent=2
        ).splitlines()

    changes = list(
        unified_diff(lines(before), lines(after), "当前配置", "候选配置", lineterm="")
    )
    return {
        "diff": "\n".join(changes[:400]),
        "truncated": len(changes) > 400,
        "diff_scope": "redacted",
    }


def invalid(message):
    raise Failure("invalid_edit", message)


def clean_value(value):
    if (
        not isinstance(value, str)
        or not value.strip()
        or any(ord(char) < 32 for char in value)
    ):
        invalid("配置值须为非空的单行字符串")
    return value


def sequence_edit(items, edit, value):
    kind = edit.operation.split("_", 1)[0]
    if kind == "add":
        position = edit.position
        if position is None:
            position = len(items)
            if edit.operation == "add_rule":
                position = next(
                    (
                        i
                        for i, item in enumerate(items)
                        if item.split(",", 1)[0].strip() == "MATCH"
                    ),
                    position,
                )
        if position > len(items):
            invalid("插入位置超出序列")
        items.insert(position, value)
        return
    index = edit.index
    if index is None or index >= len(items):
        invalid("必须提供有效的现有索引")
    if kind == "update":
        items[index] = value
    elif kind == "remove":
        items.pop(index)
    else:
        if edit.position is None or edit.position >= len(items):
            invalid("必须提供有效的最终位置")
        comment = items.ca.items.get(index) if hasattr(items, "ca") else None
        item = items.pop(index)
        items.insert(edit.position, item)
        if comment:
            items.ca.items[edit.position] = comment


def yaml_references(data):
    references = Counter()
    stack = [data]
    while stack:
        node = stack.pop()
        anchor = getattr(node, "anchor", None)
        if anchor and anchor.value is not None:
            anchor.always_dump = True
        if not isinstance(node, (Mapping, list)):
            continue
        references[id(node)] += 1
        if references[id(node)] > 1:
            continue
        if isinstance(node, CommentedMap):
            for key, value in node.non_merged_items():
                stack.extend((key, value))
            stack.extend(node.merge)
        elif isinstance(node, Mapping):
            stack.extend(node.values())
        else:
            stack.extend(node)
    return references


def edit_target(data, path, factory, references):
    for index, key in enumerate(path):
        if (
            isinstance(data, CommentedMap)
            and key in data
            and not any(local == key for local, _ in data.non_merged_items())
        ):
            invalid("目标字段继承自 YAML 合并项，编辑会影响其来源")
        data = data.setdefault(key, factory() if index == len(path) - 1 else {})
        if references[id(data)] > 1:
            invalid("目标字段使用共享 YAML 容器，编辑会影响其他引用")
    return data


def expected_target(data, path, factory):
    # 对有效值做路径复制，使预期结果不受别名和合并缓存的影响。
    for index, key in enumerate(path):
        value = data.get(key, factory() if index == len(path) - 1 else {})
        copy = dict(value) if isinstance(value, Mapping) else list(value)
        data[key] = copy
        data = copy
    return data


def protect_anchor(value):
    anchor = getattr(value, "anchor", None)
    if anchor and anchor.value is not None:
        invalid("目标值包含 YAML 锚点，无法保留该锚点并替换或删除其值")


def check_mapping_edit(mapping, key, *, remove):
    if not isinstance(mapping, CommentedMap):
        return
    inherited = any(key in source for source in mapping.merge)
    if remove and inherited:
        invalid("无法删除 YAML 继承项并保留合并关系")
    for local_key, value in mapping.non_merged_items():
        if key == local_key:
            protect_anchor(value)
            if remove:
                protect_anchor(local_key)
            break


def edit_config(data, edits, *, expected=False):
    references = Counter() if expected else yaml_references(data)

    def target(path, factory):
        if expected:
            return expected_target(data, path, factory)
        return edit_target(data, path, factory, references)

    for edit in edits:
        operation = edit.operation
        value = edit.value
        if operation.endswith("_host"):
            key = edit.key
            if key != "*" and not valid_domain(key, pattern=True):
                invalid("Hosts 记录需要有效域名")
            hosts = target(("hosts",), dict)
            check_mapping_edit(hosts, key, remove=operation == "remove_host")
            if operation == "set_host":
                values = value if isinstance(value, list) else [value]
                if not values or any(
                    not ip(item) and not valid_domain(item) for item in values
                ):
                    invalid("Hosts 值须为 IP 地址、地址列表或域名别名")
                hosts[key] = value
            elif key in hosts:
                del hosts[key]
            else:
                invalid("Hosts 记录不存在")
        elif operation.endswith("_nameserver_policy"):
            if dns_pattern(edit.key) == "[已隐藏]":
                invalid("无效的 Nameserver Policy 匹配项")
            policy = target(("dns", "nameserver-policy"), dict)
            check_mapping_edit(
                policy, edit.key, remove=operation == "remove_nameserver_policy"
            )
            if operation == "set_nameserver_policy":
                if isinstance(value, list):
                    if not value or len(value) > 32:
                        invalid("Nameserver Policy 需要 1 至 32 个上游")
                    policy[edit.key] = [clean_value(item) for item in value]
                else:
                    policy[edit.key] = clean_value(value)
            elif edit.key in policy:
                del policy[edit.key]
            else:
                invalid("Nameserver Policy 记录不存在")
        else:
            if operation.endswith("_rule"):
                items = target(("rules",), list)
            else:
                items = target(("dns", "fake-ip-filter"), list)
            if operation.startswith(("add_", "update_")):
                value = clean_value(value)
            if (
                not expected
                and operation.startswith(("update_", "remove_"))
                and edit.index is not None
                and edit.index < len(items)
            ):
                protect_anchor(items[edit.index])
            sequence_edit(items, edit, value)
    return data


def yaml_structure(contents):
    anchors = Counter()
    merges = Counter()
    seen = set()
    stack = [yaml_handler().compose(contents.decode("utf-8"))]
    while stack:
        node = stack.pop()
        if node.anchor is not None:
            anchors[node.anchor] += 1
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, MappingNode):
            for key, value in node.value:
                if key.tag == "tag:yaml.org,2002:merge":
                    sources = (
                        tuple(item.anchor for item in value.value)
                        if isinstance(value, SequenceNode)
                        else value.anchor
                    )
                    merges[value.anchor, sources] += 1
                stack.extend((key, value))
        elif isinstance(node, SequenceNode):
            stack.extend(node.value)
    return anchors, merges


def same_yaml_values(expected, actual):
    # 记住已比较的节点对，避免重复遍历别名指向的子树。
    seen = set()

    def compare(left, right):
        if isinstance(left, (Mapping, list)):
            pair = (id(left), id(right))
            if pair in seen:
                return True
            seen.add(pair)
        if isinstance(left, Mapping):
            return (
                isinstance(right, Mapping)
                and left.keys() == right.keys()
                and all(compare(value, right[key]) for key, value in left.items())
            )
        if isinstance(left, list):
            return (
                isinstance(right, list)
                and len(left) == len(right)
                and all(compare(a, b) for a, b in zip(left, right, strict=True))
            )
        if isinstance(left, TaggedScalar):
            return (
                isinstance(right, TaggedScalar)
                and left.tag == right.tag
                and compare(left.value, right.value)
            )
        for kind in (bool, int, float, str):
            if isinstance(left, kind):
                if not isinstance(right, kind) or (
                    kind is int and isinstance(right, bool)
                ):
                    return False
                if kind is float and isnan(left) and isnan(right):
                    return True
                return left == right
        return type(left) is type(right) and left == right

    return compare(expected, actual)


def rule_warnings(rules):
    warnings = []
    seen = {}
    domain_policies = {}
    suffixes = {}
    catch_all = None
    for index, rule in enumerate(rules):
        parts = [part.strip() for part in rule.split(",")]
        normalized = ",".join(parts)
        if normalized in seen:
            warnings.append(
                {"type": "duplicate", "index": index, "earlier": seen[normalized]}
            )
        seen.setdefault(normalized, index)
        if catch_all is not None:
            warnings.append(
                {"type": "after_match", "index": index, "earlier": catch_all}
            )
        if parts[0] == "MATCH" and catch_all is None:
            catch_all = index
        if len(parts) >= 3 and parts[0] in {"DOMAIN", "DOMAIN-SUFFIX"}:
            domain, policy = parts[1].lower(), parts[2]
            key = (parts[0], domain)
            previous = domain_policies.get(key)
            suffix_match = next(
                (
                    suffixes[suffix]
                    for offset in range(len(domain.split(".")))
                    if (suffix := ".".join(domain.split(".")[offset:])) in suffixes
                ),
                None,
            )
            for match in {item for item in (previous, suffix_match) if item}:
                if match[1] != policy:
                    warnings.append(
                        {"type": "domain_overlap", "index": index, "earlier": match[0]}
                    )
            domain_policies.setdefault(key, (index, policy))
            if parts[0] == "DOMAIN-SUFFIX":
                suffixes.setdefault(domain, (index, policy))
        if len(warnings) >= 100:
            break
    return warnings[:100]


# 审批记录与备份


def identifier(value):
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise Failure("invalid_id", "无效的变更或备份 ID")
    return value


def private_directory(directory: Path):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise Failure(
            "state_permissions", "状态和备份目录须归服务用户所有且仅该用户可访问"
        )
    return directory


def sync_directory(directory):
    descriptor = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path, contents):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(contents)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temporary, path)
            sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def safe_read(path, limit=MAX_CONFIG):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as handle:
        info = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise Failure("state_permissions", "无效的本地状态文件权限")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise Failure("state_size", "本地状态文件超过大小限制")
    return data


class State:
    def __init__(self, settings):
        self.directory = settings.state_dir
        self.backups = settings.backup_dir
        self.binding = sha(
            json.dumps(
                [
                    settings.mihomo_api_url,
                    settings.mihomo_remote_config_path,
                    settings.smb_host,
                    settings.smb_share,
                    settings.smb_config_path,
                    str(settings.backup_dir.absolute()),
                ],
                ensure_ascii=False,
            ).encode()
        )

    def path(self, name):
        return private_directory(self.directory) / name

    @contextmanager
    def lock(self):
        path = self.path("transaction.lock")
        descriptor = os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Failure("busy", "已有配置事务正在执行") from None
            yield
        finally:
            os.close(descriptor)

    @staticmethod
    def write_json(path, data):
        atomic_write(path, json.dumps(data, ensure_ascii=False).encode())

    def save_preview(self, change_id, data, diff):
        now = time.time()
        for path in self.directory.glob("*.preview.json"):
            if now - path.stat().st_mtime > 900:
                path.unlink(missing_ok=True)
        self.write_json(
            self.path(f"{change_id}.preview.json"),
            {
                **data,
                "binding": self.binding,
                "expires": now + 900,
                "approved": False,
                "preview": diff,
            },
        )

    def preview(self, change_id):
        path = self.path(f"{identifier(change_id)}.preview.json")
        try:
            data = json.loads(safe_read(path))
        except FileNotFoundError:
            raise Failure("preview_missing", "变更不存在、已使用或已过期") from None
        if data["expires"] <= time.time() or data["binding"] != self.binding:
            raise Failure("preview_stale", "变更已过期或部署目标已改变")
        return path, data

    def backup(self, backup_id, contents):
        directory = private_directory(self.backups)
        path = directory / f"{identifier(backup_id)}.yaml"
        if path.exists():
            raise Failure("backup_exists", "备份 ID 已存在")
        atomic_write(path, contents)
        if safe_read(path) != contents:
            raise Failure("backup_verify", "备份读回校验失败")
        self.write_json(
            directory / f"{backup_id}.json",
            {
                "backup_id": backup_id,
                "sha256": sha(contents),
                "size": len(contents),
                "created_at": time.time(),
                "binding": self.binding,
            },
        )

    def backup_data(self, backup_id):
        directory = private_directory(self.backups)
        try:
            entry = json.loads(safe_read(directory / f"{identifier(backup_id)}.json"))
            if entry["binding"] != self.binding:
                raise Failure("backup_scope", "备份不属于当前目标")
            content = safe_read(directory / f"{backup_id}.yaml")
        except FileNotFoundError:
            raise Failure("backup_missing", "备份不存在或不完整") from None
        if sha(content) != entry["sha256"]:
            raise Failure("backup_verify", "备份完整性校验失败")
        return content

    def list_backups(self):
        directory = private_directory(self.backups)
        entries = []
        for path in directory.glob("*.json"):
            entry = json.loads(safe_read(path))
            if entry.get("binding") == self.binding:
                entries.append(
                    {
                        key: entry[key]
                        for key in ("backup_id", "sha256", "size", "created_at")
                    }
                )
        return sorted(entries, key=lambda entry: entry["created_at"], reverse=True)

    def journal(self, change_id, phase, **metadata):
        self.write_json(
            self.path("transaction.json"),
            {
                "change_id": change_id,
                "backup_id": change_id,
                "phase": phase,
                **metadata,
            },
        )

    def status(self):
        try:
            return json.loads(safe_read(self.path("transaction.json")))
        except FileNotFoundError:
            return {"phase": "idle"}


# 重载后的验证


class Validator:
    def __init__(self, settings):
        self.settings = settings

    async def run(self, *args):
        binary = self.settings.mihomo_validator
        if not binary or not binary.is_absolute():
            return "unavailable", b""
        try:
            process = await asyncio.create_subprocess_exec(
                str(binary),
                *args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin", "LANG": "C"},
            )
        except OSError:
            return "unavailable", b""
        stdout = process.stdout
        assert stdout is not None  # stdout=PIPE always creates a reader.
        output = b""
        try:
            async with asyncio.timeout(20):
                while chunk := await stdout.read(4096):
                    output = (output + chunk)[-8192:]
                code = await process.wait()
        except (TimeoutError, asyncio.CancelledError) as error:
            if process.returncode is None:
                process.kill()
                await process.communicate()
            if isinstance(error, asyncio.CancelledError):
                raise
            return "timeout", b""
        return ("passed" if code == 0 else "failed"), output

    async def validate(self, candidate):
        binary = self.settings.mihomo_validator
        home = self.settings.mihomo_validator_home
        if binary is None:
            return {"status": "skipped", "reason": "binary_not_configured"}
        if home is None:
            return {"status": "unavailable", "reason": "home_not_configured"}
        if (
            not binary.is_absolute()
            or not binary.is_file()
            or not os.access(binary, os.X_OK)
        ):
            return {"status": "unavailable", "reason": "binary_not_executable"}
        if not home.is_absolute() or not home.is_dir():
            return {"status": "unavailable", "reason": "invalid_home"}
        status, output = await self.run("-v")
        if status != "passed":
            return {"status": status, "reason": "version_command"}
        match = re.search(
            rb"^Mihomo Meta ([A-Za-z0-9._+-]{1,80}) ", output, flags=re.MULTILINE
        )
        if not match:
            return {"status": "unavailable", "reason": "version_output"}
        native_version = match[1].decode("ascii")
        try:
            with tempfile.TemporaryDirectory(
                prefix="mihomo-validation-", dir=home
            ) as temp:
                path = Path(temp) / "config.yaml"
                path.write_bytes(candidate)
                status, output = await self.run("-t", "-d", str(home), "-f", str(path))
                success = f"configuration file {path} test is successful".encode()
                if status == "passed" and (
                    not output.splitlines() or output.splitlines()[-1] != success
                ):
                    status = "failed"
        except OSError:
            return {"status": "unavailable", "reason": "temporary_config"}
        result = {"status": status, "version": native_version}
        if status != "passed":
            result["reason"] = "config_test"
        return result


RULE_TYPES = {
    "DOMAIN": "Domain",
    "DOMAIN-SUFFIX": "DomainSuffix",
    "DOMAIN-KEYWORD": "DomainKeyword",
    "MATCH": "Match",
    "RULE-SET": "RuleSet",
    "GEOIP": "GeoIP",
    "GEOSITE": "GeoSite",
}


async def verify_rules(api, rules):
    response = await api.get("rules")
    actual = response.get("rules")
    if not isinstance(actual, list) or len(actual) != len(rules):
        raise Failure("rule_verification", "活动规则数量与候选配置不同")
    partial = False
    for index, (rule, current) in enumerate(zip(rules, actual, strict=True)):
        parts = [part.strip() for part in rule.split(",")]
        supported = parts[0] in RULE_TYPES and len(parts) >= (
            2 if parts[0] == "MATCH" else 3
        )
        if not supported:
            partial = True
            continue
        expected = (
            RULE_TYPES[parts[0]],
            "" if parts[0] == "MATCH" else parts[1],
            parts[1] if parts[0] == "MATCH" else parts[2],
        )
        observed = current.get("type"), current.get("payload"), current.get("proxy")
        if (
            tuple(value.casefold() for value in expected[:2])
            != tuple(str(value).casefold() for value in observed[:2])
            or expected[2] != observed[2]
            or current.get("index", index) != index
        ):
            raise Failure("rule_verification", "活动规则内容或顺序与候选配置不同")
    return "partial" if partial else "passed"


async def probe_dns(settings, name, version):
    kind = "A" if version == 4 else "AAAA"
    query = dns.message.make_query(name.rstrip(".") + ".", kind)
    try:
        response, _ = await dns.asyncquery.udp_with_fallback(
            query,
            settings.dns_probe_host,
            port=settings.dns_probe_port,
            timeout=3,
        )
    except OSError, dns.exception.DNSException, ValueError:
        raise Failure("dns_probe", "Mihomo DNS 监听器探测失败") from None
    if response.rcode() != dns.rcode.NOERROR:
        return set()
    return {
        address
        for group in response.answer
        for item in group
        if (address := ip(getattr(item, "address", None)))
    }


async def verify(settings, api, before, after):
    version = await api.get("version")
    if not isinstance(version, dict) or not version.get("version"):
        raise Failure("api_verification", "重载后无法确认 Mihomo 版本")
    result = {"controller": "passed"}
    if before.get("rules") != after.get("rules"):
        result["rules"] = await verify_rules(api, after.get("rules", []))
    old_hosts, hosts = before.get("hosts", {}), after.get("hosts", {})
    if old_hosts != hosts:
        result["hosts"] = "passed"
        for name in set(old_hosts) | set(hosts):
            if old_hosts.get(name) == hosts.get(name):
                continue
            value = hosts.get(name)
            values = value if isinstance(value, list) else [value]
            addresses = {address for item in values if (address := ip(item))}
            if not settings.dns_probe_host or not valid_domain(name) or not addresses:
                result["hosts"] = "partial"
                continue
            for version in {6 if ":" in address else 4 for address in addresses}:
                expected = {
                    address
                    for address in addresses
                    if (":" in address) == (version == 6)
                }
                if not expected.issubset(await probe_dns(settings, name, version)):
                    raise Failure(
                        "hosts_verification", "DNS 监听器返回的地址与 Hosts 配置不同"
                    )
    if before.get("dns") != after.get("dns"):
        result["dns_policy"] = "partial"
        if settings.dns_probe_host and settings.dns_expected_answers:
            for name, addresses in settings.dns_expected_answers.items():
                values = {str(address) for address in addresses}
                for version in {6 if ":" in address else 4 for address in values}:
                    expected = {
                        address
                        for address in values
                        if (":" in address) == (version == 6)
                    }
                    if expected != await probe_dns(settings, name, version):
                        raise Failure("dns_verification", "DNS 探针结果与预设地址不同")
            result["dns_policy"] = "probes_passed"
    return result


# 写入事务


class Transactions:
    def __init__(self, settings, storage, api, secrets, validator=None):
        self.settings = settings
        self.storage = storage
        self.api = api
        self.secrets = secrets
        self.state = State(settings)
        self.validator = validator or Validator(settings)
        self.tasks = set()

    def candidate(self, original, record):
        if record.get("restore"):
            return self.state.backup_data(record["restore"])
        data = load(original)
        edits = [Edit.model_validate(item) for item in record["edits"]]
        try:
            yaml_references(data)
            before = dump(data)
            candidate = dump(edit_config(data, edits))
        except Failure:
            raise
        except Exception:  # noqa: BLE001 - YAML library errors can expose source text
            invalid("无法安全序列化候选 YAML 配置")
        if len(candidate) > MAX_CONFIG:
            raise Failure("config_size", "候选配置超过大小限制")
        expected = edit_config(dict(load(original)), edits, expected=True)
        if not same_yaml_values(expected, load(candidate)):
            invalid("候选 YAML 的有效值与授权编辑不一致")
        if candidate == before:
            return original
        try:
            preserves_structure = yaml_structure(original) == yaml_structure(candidate)
        except Exception:  # noqa: BLE001 - YAML library errors can expose source text
            invalid("无法校验候选 YAML 的锚点及合并关系")
        if not preserves_structure:
            invalid("候选 YAML 未保留原有锚点、别名或合并关系")
        return candidate

    async def preview(self, edits=(), restore=None, expected_sha256=None):
        if not restore and not 1 <= len(edits) <= 32:
            raise Failure("invalid_edits", "每份预览需包含 1 至 32 个编辑")
        original = await self.storage.read()
        if expected_sha256 and sha(original) != expected_sha256:
            raise Failure("conflict", "配置已变化，请重新读取规则或 DNS 快照")
        record = {
            "original_sha256": sha(original),
            "restore": restore,
            "edits": [edit.model_dump() for edit in edits],
        }
        candidate = self.candidate(original, record)
        if candidate == original:
            raise Failure("no_change", "候选配置与原文件相同")
        before, after = load(original), load(candidate)
        if len(candidate) > MAX_CONFIG:
            raise Failure("config_size", "候选配置超过大小限制")
        change_id = uuid4().hex
        summary = {
            **diff(before, after, self.secrets),
            "candidate_sha256": sha(candidate),
            "original_sha256": sha(original),
            "rule_warnings": rule_warnings(after.get("rules", [])),
            "restore_backup_id": restore,
            "operations": [edit.operation for edit in edits],
        }
        with self.state.lock():
            self.state.save_preview(
                change_id, {**record, "candidate_sha256": sha(candidate)}, summary
            )
        return {
            "change_id": change_id,
            "expires_in_seconds": 900,
            **summary,
            "yaml": "passed",
            "approval": (
                "local_required"
                if self.settings.require_local_config_approval
                else "client_managed"
            ),
        }

    async def check(self, record):
        original = await self.storage.read()
        if sha(original) != record["original_sha256"]:
            raise Failure("conflict", "配置已变化，请重新生成预览")
        candidate = self.candidate(original, record)
        if sha(candidate) != record["candidate_sha256"]:
            raise Failure("candidate_changed", "候选内容与预览不一致")
        return original, candidate

    async def validate(self, change_id):
        with self.state.lock():
            _, record = self.state.preview(change_id)
            _, candidate = await self.check(record)
            return {
                "yaml": "passed",
                "native": await self.validator.validate(candidate),
            }

    async def apply(self, change_id):
        task = asyncio.create_task(self._apply(change_id))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        # Let an in-flight transaction finish even if MCP cancels its request.
        return await asyncio.shield(task)

    async def _apply(self, change_id):
        if not self.settings.enable_config_writes:
            raise Failure("writes_disabled", "持久化写入尚未启用")
        if not self.settings.mihomo_remote_config_path:
            raise Failure("container_path", "尚未配置 Mihomo 容器内配置路径")
        with self.state.lock():
            if self.state.status()["phase"] in {
                "writing",
                "reloading",
                "recovery_required",
            }:
                raise Failure("recovery_required", "已有未核对的配置事务，请在本机检查")
            path, record = self.state.preview(change_id)
            if self.settings.require_local_config_approval and not record["approved"]:
                raise Failure("approval_required", "请在 openSUSE 本机批准该变更")
            original, candidate = await self.check(record)
            native = await self.validator.validate(candidate)
            if native["status"] == "passed":
                running = await self.api.get("version")
                if (
                    not native.get("version")
                    or running.get("version") != native["version"]
                ):
                    raise Failure(
                        "validator_version", "本机校验器与容器内 Mihomo 版本须一致"
                    )
            elif native != {"status": "skipped", "reason": "binary_not_configured"}:
                raise Failure("native_validation", "Mihomo 原生校验未通过或不可用")
            if await self.storage.read() != original:
                raise Failure("conflict", "配置已变化，请重新生成预览")
            if self.state.preview(change_id)[1]["candidate_sha256"] != sha(candidate):
                raise Failure("candidate_changed", "候选内容与批准记录不一致")
            path.unlink()
            sync_directory(path.parent)
            self.state.backup(change_id, original)
            self.state.journal(
                change_id,
                "writing",
                native=native,
                original_sha256=sha(original),
                candidate_sha256=sha(candidate),
            )
            reload_attempted = False
            try:
                try:
                    await self.storage.replace(candidate, original, change_id)
                except Failure as error:
                    if (
                        error.code == "conflict"
                        or await self.storage.read() != candidate
                    ):
                        raise
                if await self.storage.read() != candidate:
                    raise Failure("file_verification", "写入后配置内容发生变化")
                self.state.journal(
                    change_id,
                    "reloading",
                    native=native,
                    original_sha256=sha(original),
                    candidate_sha256=sha(candidate),
                )
                reload_attempted = True
                await self.api.reload(self.settings.mihomo_remote_config_path)
                checks = await verify(
                    self.settings, self.api, load(original), load(candidate)
                )
                if record.get("restore"):
                    checks["other_config_sections"] = "not_probed"
                if await self.storage.read() != candidate:
                    raise Failure("file_verification", "重载后配置内容发生变化")
            except Exception as error:  # noqa: BLE001 - every post-write failure needs reconciliation
                cause = (
                    error.code if isinstance(error, Failure) else "transaction_error"
                )
                return await self.recover(
                    change_id,
                    original,
                    candidate,
                    reload_attempted,
                    cause,
                    native,
                    smb_details=error.details
                    if isinstance(error, SMBReplaceFailure)
                    else None,
                )
            self.state.journal(
                change_id, "committed", native=native, verification=checks
            )
            return {
                "status": "committed",
                "backup_id": change_id,
                "verification": checks,
                "native": native,
            }

    async def recover(
        self,
        change_id,
        original,
        candidate,
        reload_attempted,
        cause,
        native,
        *,
        smb_details=None,
    ):
        result = "recovery_required"
        file_restored = False
        recovery_error = None
        try:
            current = await self.storage.read()
            if current == candidate:
                try:
                    await self.storage.replace(original, candidate, uuid4().hex)
                except Failure:
                    if await self.storage.read() != original:
                        raise
                current = await self.storage.read()
            if current == original:
                file_restored = True
                if reload_attempted:
                    await self.api.reload(self.settings.mihomo_remote_config_path)
                    await verify(
                        self.settings, self.api, load(candidate), load(original)
                    )
                    file_restored = await self.storage.read() == original
                if file_restored and cause not in {"api_timeout", "api_transport"}:
                    result = "rolled_back"
        except Exception as error:  # noqa: BLE001 - preserve recovery evidence
            recovery_error = (
                error.code if isinstance(error, Failure) else "recovery_error"
            )
        diagnostics = {"smb": smb_details} if smb_details else {}
        self.state.journal(
            change_id,
            result,
            **diagnostics,
            cause=cause,
            native=native,
            recovery_error=recovery_error,
            file_restored=file_restored,
            original_sha256=sha(original),
            candidate_sha256=sha(candidate),
        )
        return {
            "status": result,
            **diagnostics,
            "cause": cause,
            "recovery_error": recovery_error,
            "backup_id": change_id,
            "file_restored": file_restored,
            "native": native,
        }
