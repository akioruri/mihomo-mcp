import asyncio

import httpx
import pytest

from mihomo_mcp.api import Failure, MihomoAPI
from mihomo_mcp.config import Edit, Transactions, Validator, load


class MemoryStorage:
    def __init__(self, content):
        self.content = content
        self.events = []
        self.behavior = None

    async def read(self):
        return self.content

    async def replace(self, candidate, original, change_id):
        assert len(change_id) == 32
        assert self.content == original
        self.events.append(candidate)
        self.content = candidate
        if self.behavior:
            self.behavior()


class MockValidator:
    accepted = True
    version = "v1.19.34"

    async def validate(self, candidate):
        assert load(candidate)
        return {
            "status": "passed" if self.accepted else "failed",
            "version": self.version,
        }


@pytest.fixture
async def harness(settings, config_bytes):
    storage = MemoryStorage(config_bytes)
    events = []
    failures = []

    def handler(request):
        if request.url.path == "/version":
            return httpx.Response(200, json={"version": "v1.19.34"})
        if request.url.path == "/rules":
            assert request.method == "GET"
            rules = []
            for rule in load(storage.content)["rules"]:
                kind, *parts = rule.split(",")
                rules.append(
                    {
                        "type": {"DOMAIN": "Domain", "MATCH": "Match"}[kind],
                        "payload": parts[0] if kind == "DOMAIN" else "",
                        "proxy": parts[-1],
                    }
                )
            return httpx.Response(200, json={"rules": rules})
        assert request.method == "PUT" and request.url.path == "/configs"
        assert request.url.params["force"] == "true"
        assert request.content == b'{"path":"/etc/mihomo/config.yaml","payload":""}'
        events.append(storage.content)
        code = failures.pop(0) if failures else 204
        if code == "timeout":
            raise httpx.ReadTimeout("token-not-for-output")
        return httpx.Response(code)

    api = MihomoAPI(
        "http://mihomo.test", "controller-secret", httpx.MockTransport(handler)
    )
    transactions = Transactions(
        settings, storage, api, ("controller-secret",), MockValidator()
    )
    yield transactions, storage, events, failures
    await api.client.aclose()


async def preview_host(transactions):
    preview = await transactions.preview(
        [Edit(operation="set_host", key="plex.example.com", value="10.10.10.32")]
    )
    assert "controller-secret" not in str(preview)
    return preview["change_id"]


def approve(transactions, change_id):
    with transactions.state.lock():
        path, entry = transactions.state.preview(change_id)
        transactions.state.write_json(path, {**entry, "approved": True})


async def test_optional_local_approval(harness):
    transactions, storage, _, _ = harness
    transactions.settings.require_local_config_approval = True
    change_id = await preview_host(transactions)
    _, record = transactions.state.preview(change_id)
    assert not record["approved"]
    with pytest.raises(Failure) as error:
        await transactions.apply(change_id)
    assert error.value.code == "approval_required"
    assert not storage.events
    approve(transactions, change_id)
    assert (await transactions.apply(change_id))["status"] == "committed"


async def test_client_authorized_backup_and_restore(config_bytes, harness):
    transactions, storage, reloads, _ = harness
    change_id = await preview_host(transactions)
    assert (await transactions.validate(change_id))["native"]["status"] == "passed"
    applied = await transactions.apply(change_id)
    assert (
        applied["status"] == "committed"
        and applied["verification"]["hosts"] == "partial"
    )
    assert applied["native"] == {"status": "passed", "version": "v1.19.34"}
    assert len(reloads) == 1
    assert transactions.state.backup_data(change_id) == config_bytes
    assert transactions.state.list_backups()[0]["backup_id"] == change_id
    with pytest.raises(Failure) as error:
        await transactions.apply(change_id)
    assert error.value.code == "preview_missing"
    restore = (await transactions.preview(restore=change_id))["change_id"]
    assert (await transactions.apply(restore))["status"] == "committed"
    assert storage.content == config_bytes


async def test_concurrent_external_modification_is_never_overwritten(harness):
    transactions, storage, reloads, _ = harness
    change_id = await preview_host(transactions)
    storage.content += b"\n# external write\n"
    with pytest.raises(Failure) as error:
        await transactions.apply(change_id)
    assert error.value.code == "conflict"
    assert not storage.events and not reloads


async def test_native_rejection_and_version_mismatch_block_writes(harness):
    transactions, storage, _, _ = harness
    change_id = await preview_host(transactions)
    transactions.validator.accepted = False
    with pytest.raises(Failure) as error:
        await transactions.apply(change_id)
    assert error.value.code == "native_validation"
    transactions.validator.accepted = True
    transactions.validator.version = "v1.19.30"
    with pytest.raises(Failure) as error:
        await transactions.apply(change_id)
    assert error.value.code == "validator_version"
    assert not storage.events


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        (400, 204, "rolled_back"),
        (503, 503, "recovery_required"),
        ("timeout", 204, "recovery_required"),
    ],
)
async def test_reload_failure_recovery(first, second, expected, harness, config_bytes):
    transactions, storage, reloaded, failures = harness
    change_id = await preview_host(transactions)
    failures[:] = [first, second]
    result = await transactions.apply(change_id)
    assert result["status"] == expected
    assert storage.content == config_bytes == reloaded[-1]
    assert result["file_restored"] is True
    assert "token-not-for-output" not in str(result)


async def test_ambiguous_smb_reply_with_matching_readback(harness):
    transactions, storage, reloaded, _ = harness
    change_id = await preview_host(transactions)

    def fail():
        raise Failure("smb_replace", "替换结果未知")

    storage.behavior = fail
    assert (await transactions.apply(change_id))["status"] == "committed"
    assert len(reloaded) == 1


async def test_external_write_after_replace_leaves_recovery_journal(harness):
    transactions, storage, reloaded, _ = harness
    change_id = await preview_host(transactions)

    def external_write():
        storage.content = b"rules: []\n"

    storage.behavior = external_write
    assert (await transactions.apply(change_id))["status"] == "recovery_required"
    assert not reloaded and storage.content == b"rules: []\n"
    second = await preview_host(transactions)
    with pytest.raises(Failure) as error:
        await transactions.apply(second)
    assert error.value.code == "recovery_required"


async def test_open_request_cancellation_does_not_interrupt_write(harness):
    transactions, storage, _, _ = harness
    original_replace = storage.replace
    started = asyncio.Event()
    complete = asyncio.Event()

    async def delayed(*args):
        started.set()
        await complete.wait()
        await original_replace(*args)

    storage.replace = delayed
    change_id = await preview_host(transactions)
    request = asyncio.create_task(transactions.apply(change_id))
    await started.wait()
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request
    running = tuple(transactions.tasks)
    complete.set()
    await asyncio.gather(*running)
    assert transactions.state.status()["phase"] == "committed"


async def test_validator_requires_explicit_success(tmp_path, settings):
    script = tmp_path / "fake-mihomo"
    script.write_text(
        '#!/bin/sh\nif [ "$1" = -v ]; then echo "Mihomo Meta v1.19.34 test"; fi\nexit 0\n'
    )
    script.chmod(0o700)
    settings.mihomo_validator = script
    settings.mihomo_validator_home = tmp_path
    validator = Validator(settings)
    assert (await validator.validate(b"rules: []"))["status"] == "failed"
    script.write_text(
        '#!/bin/sh\nif [ "$1" = -v ]; then echo "Mihomo Meta v1.19.34 test"; '
        'else echo "configuration file $5 test is successful"; fi\n'
    )
    assert await validator.validate(b"rules: []") == {
        "status": "passed",
        "version": "v1.19.34",
    }


async def test_expected_snapshot_hash_guards_positional_preview(harness):
    from mihomo_mcp.config import sha

    transactions, storage, _, _ = harness
    initial = sha(storage.content)
    storage.content += b"\n# external write\n"
    with pytest.raises(Failure) as error:
        await transactions.preview(
            [Edit(operation="remove_rule", index=0)],
            expected_sha256=initial,
        )
    assert error.value.code == "conflict"


async def test_cli_approval_uses_bound_preview(harness, monkeypatch, capsys):
    from argparse import Namespace

    from mihomo_mcp.mcp import local_command

    transactions, _, _, _ = harness
    change_id = await preview_host(transactions)
    monkeypatch.setattr("builtins.input", lambda _message: change_id)
    local_command(
        Namespace(command="approve", change_id=change_id), transactions.settings
    )
    output = capsys.readouterr().out
    assert "10.10.10.32" in output and "controller-secret" not in output
    assert (await transactions.apply(change_id))["status"] == "committed"


async def test_noop_edit_keeps_existing_bytes(harness, config_bytes):
    transactions, storage, _, _ = harness
    with pytest.raises(Failure) as error:
        await transactions.preview(
            [
                Edit(operation="set_host", key="plex.example.com", value="10.10.10.31"),
            ]
        )
    assert error.value.code == "no_change"
    assert storage.content == config_bytes


async def test_preview_validate_and_apply_merged_config(harness, merged_config_bytes):
    transactions, storage, reloads, _ = harness
    storage.content = merged_config_bytes
    before = load(storage.content)
    host = "plex.akioruri.cloud"
    rule = f"DOMAIN,{host},DIRECT"
    fake_ip_rule = f"DOMAIN,{host},real-ip"
    preview = await transactions.preview(
        [
            Edit(operation="set_host", key=host, value="10.10.10.5"),
            Edit(operation="add_fake_ip_filter", value=fake_ip_rule, position=0),
            Edit(operation="add_rule", value=rule, position=0),
            Edit(operation="set_nameserver_policy", key="+.test", value="192.0.2.4"),
        ]
    )
    assert preview["yaml"] == "passed"
    assert preview["approval"] == "client_managed"
    assert all(value in preview["diff"] for value in (host, rule, fake_ip_rule))
    change_id = preview["change_id"]
    assert (await transactions.validate(change_id))["native"]["status"] == "passed"
    assert storage.content == merged_config_bytes
    assert not reloads
    assert (await transactions.apply(change_id))["status"] == "committed"
    after = load(storage.content)
    assert list(after) == list(before)
    assert after["defaults"] is after["defaults-alias"]
    assert (
        after["hosts"].merge[0] is after["fallback-hosts"].merge[0] is after["defaults"]
    )
    assert after["dns"].merge[0] is after["dns-base"]
    assert after["dns"]["nameserver-policy"].merge[0] is after["policy-base"]
    assert after["hosts"] == {**before["hosts"], host: "10.10.10.5"}
    assert after["rules"] == [rule, *before["rules"]]
    assert after["dns"] == {
        **before["dns"],
        "fake-ip-filter": [fake_ip_rule, *before["dns"]["fake-ip-filter"]],
        "nameserver-policy": {
            **before["dns"]["nameserver-policy"],
            "+.test": "192.0.2.4",
        },
    }
    for key in before.keys() - {"hosts", "rules", "dns"}:
        assert before[key] == after[key]
    for comment in (
        "合成配置",
        "继承的主机",
        "保留 Hosts 合并",
        "保留过滤注释",
        "保留规则注释",
    ):
        assert f"# {comment}" in storage.content.decode()
    assert storage.content.count(b"<<:") == merged_config_bytes.count(b"<<:")
    assert transactions.state.backup_data(change_id) == merged_config_bytes
    restore = (await transactions.preview(restore=change_id))["change_id"]
    assert (await transactions.apply(restore))["status"] == "committed"
    assert storage.content == merged_config_bytes


async def test_preview_rejects_unexpected_serialized_change(harness, monkeypatch):
    from mihomo_mcp import config

    transactions, storage, _, _ = harness
    original = storage.content
    original_dump = config.dump

    def altered_dump(data):
        output = original_dump(data)
        if "unexpected.example.com" in data["hosts"]:
            return output + b"unrelated: true\n"
        return output

    monkeypatch.setattr(config, "dump", altered_dump)
    with pytest.raises(Failure, match="有效值与授权编辑不一致"):
        await transactions.preview(
            [Edit(operation="set_host", key="unexpected.example.com", value="::1")]
        )
    assert storage.content == original


async def test_preview_rejects_lossy_empty_yaml_merge(harness):
    transactions, storage, _, _ = harness
    storage.content = b"hosts: {<<: []}\n"
    with pytest.raises(Failure, match="未保留原有锚点、别名或合并关系"):
        await transactions.preview(
            [Edit(operation="set_host", key="plex.example.com", value="::1")]
        )
    assert storage.content == b"hosts: {<<: []}\n"


async def test_expired_preview_and_disabled_writes(harness):
    transactions, storage, reloads, _ = harness
    change_id = await preview_host(transactions)
    transactions.settings.enable_config_writes = False
    with pytest.raises(Failure) as error:
        await transactions.apply(change_id)
    assert error.value.code == "writes_disabled"
    transactions.settings.enable_config_writes = True
    path, record = transactions.state.preview(change_id)
    transactions.state.write_json(path, {**record, "expires": 0})
    for action in (transactions.validate, transactions.apply):
        with pytest.raises(Failure) as error:
            await action(change_id)
        assert error.value.code == "preview_stale"
    assert not storage.events and not reloads


@pytest.mark.parametrize("reload_failure", [False, True])
async def test_native_missing_binary_allows_transaction(harness, reload_failure):
    transactions, storage, reloads, failures = harness
    transactions.validator = Validator(transactions.settings)
    original = storage.content
    change_id = await preview_host(transactions)
    native = {"status": "skipped", "reason": "binary_not_configured"}
    assert await transactions.validate(change_id) == {
        "yaml": "passed",
        "native": native,
    }
    if reload_failure:
        failures[:] = [400, 204]
    applied = await transactions.apply(change_id)
    assert applied["native"] == native
    assert transactions.state.status()["native"] == native
    assert transactions.state.backup_data(change_id) == original
    if reload_failure:
        assert applied["status"] == "rolled_back"
        assert len(reloads) == 2
        assert storage.content == original == reloads[-1]
    else:
        assert applied["status"] == "committed"
        assert applied["verification"]["controller"] == "passed"
        assert reloads == [storage.content]
        assert load(storage.content)["hosts"]["plex.example.com"] == "10.10.10.32"


async def test_configured_unavailable_native_validator_blocks_writes(harness, tmp_path):
    transactions, storage, reloads, _ = harness
    transactions.settings.mihomo_validator = tmp_path / "missing-mihomo"
    transactions.settings.mihomo_validator_home = tmp_path
    transactions.validator = Validator(transactions.settings)
    change_id = await preview_host(transactions)
    result = await transactions.validate(change_id)
    assert result["native"] == {
        "status": "unavailable",
        "reason": "binary_not_executable",
    }
    with pytest.raises(Failure) as error:
        await transactions.apply(change_id)
    assert error.value.code == "native_validation"
    assert not storage.events and not reloads


async def test_client_applies_updates_moves_and_removals(harness, merged_config_bytes):
    transactions, storage, reloads, _ = harness
    storage.content = merged_config_bytes
    initial = load(storage.content)
    preview = await transactions.preview(
        [
            Edit(operation="set_host", key="local.example.com", value="192.0.2.5"),
            Edit(operation="set_host", key="remove.example.com", value="192.0.2.6"),
            Edit(operation="remove_host", key="remove.example.com"),
            Edit(
                operation="add_fake_ip_filter",
                value="DOMAIN,temp.example.com,real-ip",
                position=0,
            ),
            Edit(
                operation="update_fake_ip_filter",
                index=0,
                value="DOMAIN,app.example.com,real-ip",
            ),
            Edit(
                operation="add_fake_ip_filter",
                value="DOMAIN,remove.example.com,real-ip",
                position=1,
            ),
            Edit(operation="remove_fake_ip_filter", index=1),
            Edit(
                operation="set_nameserver_policy",
                key="+.app.example.com",
                value="192.0.2.7",
            ),
            Edit(
                operation="set_nameserver_policy",
                key="+.remove.example.com",
                value="192.0.2.8",
            ),
            Edit(operation="remove_nameserver_policy", key="+.remove.example.com"),
            Edit(
                operation="add_rule", value="DOMAIN,temp.example.com,DIRECT", position=1
            ),
            Edit(operation="move_rule", index=1, position=0),
            Edit(
                operation="update_rule", index=0, value="DOMAIN,app.example.com,DIRECT"
            ),
            Edit(
                operation="add_rule",
                value="DOMAIN,remove.example.com,DIRECT",
                position=1,
            ),
            Edit(operation="remove_rule", index=1),
        ]
    )
    change_id = preview["change_id"]
    assert (await transactions.validate(change_id))["native"]["status"] == "passed"
    result = await transactions.apply(change_id)
    assert result["status"] == "committed"
    assert result["verification"]["rules"] == "passed"
    assert reloads == [storage.content]
    actual = load(storage.content)
    assert actual["hosts"] == {**initial["hosts"], "local.example.com": "192.0.2.5"}
    assert actual["dns"]["fake-ip-filter"] == [
        "DOMAIN,app.example.com,real-ip",
        *initial["dns"]["fake-ip-filter"],
    ]
    assert actual["dns"]["nameserver-policy"] == {
        **initial["dns"]["nameserver-policy"],
        "+.app.example.com": "192.0.2.7",
    }
    assert actual["rules"] == ["DOMAIN,app.example.com,DIRECT", *initial["rules"]]
    assert actual["hosts"].merge[0] is actual["defaults"] is actual["defaults-alias"]


async def test_client_mode_rejects_candidate_that_differs_from_preview(harness):
    transactions, storage, reloads, _ = harness
    change_id = await preview_host(transactions)
    path, record = transactions.state.preview(change_id)
    transactions.state.write_json(path, {**record, "candidate_sha256": "0" * 64})
    for action in (transactions.validate, transactions.apply):
        with pytest.raises(Failure) as error:
            await action(change_id)
        assert error.value.code == "candidate_changed"
    assert not storage.events and not reloads


async def test_replace_diagnostics_survive_recovery(harness):
    from smbprotocol.exceptions import SMBOSError
    from smbprotocol.header import NtStatus

    from mihomo_mcp.config import SMBReplaceFailure

    transactions, storage, reloads, _ = harness
    change_id = await preview_host(transactions)

    async def denied(*_):
        raise SMBReplaceFailure(
            "replace_target", SMBOSError(NtStatus.STATUS_ACCESS_DENIED, "private-unc")
        )

    storage.replace = denied
    result = await transactions.apply(change_id)
    assert result["status"] == "rolled_back"
    assert result["cause"] == "smb_replace"
    assert result["smb"]["step"] == "replace_target"
    assert result["smb"]["ntstatus"] == "0xC0000022"
    assert transactions.state.status()["smb"] == result["smb"]
    assert "private-unc" not in str(result)
    assert not reloads
