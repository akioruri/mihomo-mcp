import errno
import io
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from smbprotocol.exceptions import SMBOSError
from smbprotocol.header import NtStatus

from mihomo_mcp.api import Failure
from mihomo_mcp.config import Settings, SMBReplaceFailure, SMBStorage
from mihomo_mcp.smb_probe import probe_smb


def mock_smb(monkeypatch, data, settings):
    import smbclient

    storage = SMBStorage(settings)
    original = str(storage._path())
    files = {original: data}
    replaced = []
    attributes = {}

    def register_session(host, **kwargs):
        assert host == "nas"
        assert kwargs["encrypt"]
        assert kwargs["require_signing"]
        assert kwargs["password"] == "smb-secret"

    @contextmanager
    def open_file(path, mode, **_kwargs):
        if mode == "rb":
            yield io.BytesIO(files[path])
            return
        if mode == "xb" and path in files:
            raise FileExistsError(errno.EEXIST, "test collision")
        assert mode in {"xb", "r+b"}
        handle = io.BytesIO(files[path] if mode == "r+b" else b"")
        yield handle
        files[path] = handle.getvalue()

    def replace(source, destination):
        assert destination == original
        replaced.append((source, destination))
        files[destination] = files.pop(source)

    monkeypatch.setattr(smbclient, "register_session", register_session)
    monkeypatch.setattr(smbclient, "open_file", open_file)
    monkeypatch.setattr(smbclient, "replace", replace)

    def remove(path):
        if path not in files:
            raise FileNotFoundError(errno.ENOENT, "test path absent")
        files.pop(path)

    monkeypatch.setattr(smbclient, "remove", remove)
    monkeypatch.setattr(
        smbclient,
        "lstat",
        lambda path: SimpleNamespace(
            st_file_attributes=attributes.get(path, 0),
        ),
    )
    return storage, original, files, replaced, attributes


async def test_smb_uses_same_directory_temp_and_checks_before_replace(
    monkeypatch, config_bytes, settings
):
    storage, original, files, replaced, _ = mock_smb(
        monkeypatch, config_bytes, settings
    )
    assert original == r"\\nas\config\mihomo\config.yaml"
    assert await storage.read() == config_bytes
    with pytest.raises(Failure, match="修改"):
        await storage.replace(b"candidate", b"stale", "a" * 32)
    assert not replaced and files == {original: config_bytes}
    await storage.replace(b"candidate", config_bytes, "a" * 32)
    assert len(replaced) == 1 and files == {original: b"candidate"}
    assert replaced[0][0].endswith(".tmp")
    assert replaced[0][0].rsplit(chr(92), 1)[0] == original.rsplit(chr(92), 1)[0]


async def test_smb_rejects_reparse_points(monkeypatch, config_bytes, settings):
    storage, original, _, _, attributes = mock_smb(monkeypatch, config_bytes, settings)
    attributes[original.rsplit(chr(92), 1)[0]] = 0x400
    with pytest.raises(Failure, match="重解析点"):
        await storage.read()


@pytest.mark.parametrize(
    "path",
    [
        "../config.yaml",
        r"sub\..\x",
        "C:/config.yaml",
        "//nas/share/x",
        "a/.. /b",
        "a/config.yaml:private",
    ],
)
def test_reject_traversal_and_alternate_data_stream(path):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, smb_config_path=path)


@pytest.mark.parametrize("supports_replace", [True, False])
def test_probe_smb_reports_steps_and_cleans_files(
    monkeypatch, config_bytes, settings, supports_replace
):
    import smbclient

    _, original, files, _, _ = mock_smb(monkeypatch, config_bytes, settings)

    def move(source, destination, *, overwrite=False):
        assert original not in {source, destination}
        assert source.rsplit(chr(92), 1)[0] == original.rsplit(chr(92), 1)[0]
        assert destination.rsplit(chr(92), 1)[0] == original.rsplit(chr(92), 1)[0]
        assert (destination in files) == overwrite
        if overwrite and not supports_replace:
            raise SMBOSError(NtStatus.STATUS_SHARING_VIOLATION, "private-unc")
        files[destination] = files.pop(source)

    monkeypatch.setattr(smbclient, "rename", move)
    monkeypatch.setattr(
        smbclient,
        "replace",
        lambda source, destination: move(source, destination, overwrite=True),
    )
    report = probe_smb(settings)
    for name in (
        "create",
        "write",
        "overwrite",
        "rename",
        "delete",
        "backup",
        "restore",
    ):
        assert report["steps"][name]["status"] == "passed"
    expected = (
        {"status": "passed"}
        if supports_replace
        else {
            "status": "failed",
            "step": "replace",
            "exception_type": "SMBOSError",
            "errno": errno.EPERM,
            "ntstatus": "0xC0000043",
        }
    )
    assert report["steps"]["replace"] == expected
    assert files == {original: config_bytes}
    assert "private-unc" not in str(report)


async def test_replace_preserves_safe_failure_step(monkeypatch, config_bytes, settings):
    import smbclient

    storage, original, files, _, _ = mock_smb(monkeypatch, config_bytes, settings)

    def denied(*_):
        raise SMBOSError(NtStatus.STATUS_SHARING_VIOLATION, "private-unc")

    monkeypatch.setattr(smbclient, "replace", denied)
    with pytest.raises(SMBReplaceFailure) as failure:
        await storage.replace(b"candidate", config_bytes, "a" * 32)
    assert failure.value.details == {
        "step": "replace_target",
        "exception_type": "SMBOSError",
        "errno": errno.EPERM,
        "ntstatus": "0xC0000043",
    }
    assert files == {original: config_bytes}


def test_probe_distinguishes_production_name_and_access_mask(
    monkeypatch, config_bytes, settings
):
    import re

    import smbclient
    from smbprotocol.open import FilePipePrinterAccessMask

    _, original, files, _, _ = mock_smb(monkeypatch, config_bytes, settings)
    open_file = smbclient.open_file

    def guarded_open(path, mode, **options):
        filename = path.rsplit(chr(92), 1)[-1]
        if (
            mode == "xb"
            and re.fullmatch(r"\.mihomo-mcp-[0-9a-f]{32}\.tmp", filename)
            and options.get("desired_access")
            != FilePipePrinterAccessMask.FILE_WRITE_DATA
        ):
            raise SMBOSError(NtStatus.STATUS_ACCESS_DENIED, path)
        return open_file(path, mode, **options)

    def move(source, destination):
        assert original not in {source, destination}
        files[destination] = files.pop(source)

    monkeypatch.setattr(smbclient, "open_file", guarded_open)
    monkeypatch.setattr(smbclient, "rename", move)
    monkeypatch.setattr(smbclient, "replace", move)
    steps = probe_smb(settings)["steps"]
    for step in ("create_plain_txt", "create_plain_tmp", "create_dot_txt"):
        assert steps[step] == {"status": "passed"}
    assert steps["create_production_temp"]["ntstatus"] == "0xC0000022"
    assert steps["create_production_temp_write_data_only"] == {"status": "passed"}
    assert files == {original: config_bytes}
