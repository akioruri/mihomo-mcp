import re

import pytest

from mihomo_mcp.api import Failure
from mihomo_mcp.config import Edit, diff, dump, edit_config, load, rule_warnings


def test_hosts_round_trip_and_redaction(config_bytes):
    before = load(config_bytes)
    data = edit_config(
        load(config_bytes),
        [
            Edit(operation="set_host", key="plex.example.com", value="10.10.10.32"),
            Edit(
                operation="set_host",
                key="nas.example.com",
                value=["10.10.10.5", "fd00::5"],
            ),
        ],
    )
    output = dump(data).decode()
    assert "'10.10.10.32'" in output
    assert "# 媒体服务器" in output
    assert list(before) == list(load(output.encode()))
    preview = diff(before, data, ("controller-secret",))["diff"]
    assert "10.10.10.31" in preview and "10.10.10.32" in preview
    for secret in ("controller-secret", "hidden-token", "private-subscription"):
        assert secret not in preview
    edit_config(data, [Edit(operation="remove_host", key="plex.example.com")])
    assert "plex.example.com" not in data["hosts"]


def test_rule_order_positions_and_preserves_comments(config_bytes):
    data = edit_config(
        load(config_bytes),
        [
            Edit(operation="add_rule", value="DOMAIN,app.example.net,PROXY"),
            Edit(operation="move_rule", index=0, position=1),
            Edit(
                operation="update_rule", index=0, value="DOMAIN,app.example.net,DIRECT"
            ),
            Edit(operation="add_rule", value="DOMAIN,b.example.net,PROXY", position=0),
            Edit(operation="remove_rule", index=0),
        ],
    )
    assert data["rules"] == [
        "DOMAIN,app.example.net,DIRECT",
        "DOMAIN-SUFFIX,example.net,DIRECT",
        "MATCH,PROXY",
    ]
    assert re.search(
        r"DOMAIN-SUFFIX,example.net,DIRECT +# 保留规则注释", dump(data).decode()
    )


def test_dns_edits_and_duplicate_rule_checks(config_bytes):
    data = edit_config(
        load(config_bytes),
        [
            Edit(
                operation="set_nameserver_policy",
                key="+.home.example.com",
                value="10.10.10.1",
            ),
            Edit(operation="remove_nameserver_policy", key="+.example.com"),
            Edit(
                operation="add_fake_ip_filter", value="+.home.example.com", position=0
            ),
            Edit(operation="update_fake_ip_filter", index=0, value="+.example.com"),
            Edit(operation="remove_fake_ip_filter", index=1),
        ],
    )
    assert data["dns"]["nameserver-policy"] == {"+.home.example.com": "10.10.10.1"}
    assert data["dns"]["fake-ip-filter"] == ["+.example.com"]
    warnings = rule_warnings(
        [
            "DOMAIN-SUFFIX,example.net,DIRECT",
            "DOMAIN,www.example.net,PROXY",
            "MATCH,DIRECT",
            "DOMAIN,www.example.net,PROXY",
        ]
    )
    assert {item["type"] for item in warnings} == {
        "domain_overlap",
        "after_match",
        "duplicate",
    }


@pytest.mark.parametrize(
    "contents", [b"a: 1\na: 2\n", b"[]", b"rules: {a: b}", b"---\n{}\n---\n{}"]
)
def test_invalid_yaml(contents):
    with pytest.raises(Failure, match="YAML"):
        load(contents)


@pytest.mark.parametrize(
    "contents",
    [
        b"a: &map {entry: 1}\nhosts: *map",
        b"hosts: &map {entry: 1}\na: *map",
        b"hosts: &map {entry: 1}\na: {<<: *map}",
    ],
)
def test_disallow_editing_shared_target(contents):
    data = load(contents)
    with pytest.raises(Failure, match="共享"):
        edit_config(
            data, [Edit(operation="set_host", key="x.example.com", value="::1")]
        )
    assert data["hosts"] == {"entry": 1}


def test_override_inherited_entry_but_reject_removing_it():
    data = load(b"defaults: &base {x.example.com: '::1'}\nhosts: {<<: *base}")
    edit_config(data, [Edit(operation="set_host", key="x.example.com", value="::2")])
    reloaded = load(dump(data))
    assert reloaded["hosts"]["x.example.com"] == "::2"
    assert reloaded["defaults"]["x.example.com"] == "::1"
    assert reloaded["hosts"].merge[0] is reloaded["defaults"]
    with pytest.raises(Failure, match="继承"):
        edit_config(reloaded, [Edit(operation="remove_host", key="x.example.com")])


def test_disallow_mutating_inherited_container():
    data = load(b"dns: {<<: {fake-ip-filter: [example.com]}}")
    with pytest.raises(Failure, match="继承"):
        edit_config(
            data,
            [Edit(operation="add_fake_ip_filter", value="example.net", position=0)],
        )
