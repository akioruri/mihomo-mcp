"""本机 SMB 同目录探测，仅操作独立测试文件。"""

import errno
from uuid import uuid4

import smbclient
from smbprotocol.open import FilePipePrinterAccessMask

from .api import Failure
from .config import SMBStorage, State, smb_error_details


def probe_smb(settings):
    storage = SMBStorage(settings)
    prefix = f".mihomo-mcp-probe-{uuid4().hex}"
    owned = set()
    steps = {}

    def run(step, action):
        try:
            action()
        except Exception as error:  # noqa: BLE001 - report only allowlisted diagnostics
            steps[step] = {"status": "failed", **smb_error_details(step, error)}
            return False
        steps[step] = {"status": "passed"}
        return True

    def create(path, contents=b"", **options):
        with smbclient.open_file(str(path), mode="xb", **options) as handle:
            owned.add(path)
            if contents:
                handle.write(contents)
                handle.flush()

    def verify(path, expected):
        if storage._read_file(path) != expected:
            raise Failure("probe_readback", "测试文件读回不一致")

    def write(path, contents, *, truncate=False):
        with smbclient.open_file(str(path), mode="r+b") as handle:
            handle.write(contents)
            if truncate:
                handle.truncate()
            handle.flush()
        verify(path, contents)

    def rename(source, destination):
        create(source, initial)
        # Reserve the destination ourselves and remove it before the no-overwrite test.
        create(destination)
        smbclient.remove(str(destination))
        smbclient.rename(str(source), str(destination))
        verify(destination, initial)

    def replace(source, destination):
        smbclient.replace(str(source), str(destination))
        verify(destination, initial)

    def backup(source, destination):
        create(source, initial)
        create(destination, storage._read_file(source))
        verify(destination, initial)

    initial = b"mihomo SMB probe\n"
    updated = b"updated\n"
    with State(settings).lock():
        path = storage._path()
        if not run("connect", storage._session):
            return {"probe": prefix, "steps": steps}
        if not run(
            "check_directory", lambda: storage._checked(path, include_leaf=False)
        ):
            return {"probe": prefix, "steps": steps}

        def scratch(suffix):
            return path.with_name(f"{prefix}-{suffix}.tmp")

        source = scratch("write")
        try:
            probe_id = uuid4().hex
            basename = f"mihomo-mcp-{probe_id}"
            for step, path_variant in (
                ("create_plain_txt", path.with_name(f"{basename}.txt")),
                ("create_plain_tmp", path.with_name(f"{basename}.tmp")),
                ("create_dot_txt", path.with_name(f".{basename}.txt")),
                ("create_production_temp", storage._temp_path(path, probe_id)),
            ):
                run(
                    step,
                    lambda path_variant=path_variant: create(path_variant, initial),
                )
            if steps["create_production_temp"]["status"] == "failed":
                run(
                    "create_production_temp_write_data_only",
                    lambda: create(
                        storage._temp_path(path, uuid4().hex),
                        initial,
                        desired_access=FilePipePrinterAccessMask.FILE_WRITE_DATA,
                    ),
                )
            if run("create", lambda: create(source)) and run(
                "write", lambda: write(source, initial)
            ):
                run("overwrite", lambda: write(source, updated, truncate=True))
            run("rename", lambda: rename(scratch("rename-src"), scratch("renamed")))
            replacement, target = scratch("replace-src"), scratch("replace-dst")
            if run(
                "prepare_replace_source", lambda: create(replacement, initial)
            ) and run("prepare_replace_target", lambda: create(target, updated)):
                run("replace", lambda: replace(replacement, target))
            delete_target = scratch("delete")
            if run("prepare_delete", lambda: create(delete_target, initial)) and run(
                "delete", lambda: smbclient.remove(str(delete_target))
            ):
                owned.discard(delete_target)
            working, saved = scratch("working"), scratch("backup")
            if run("backup", lambda: backup(working, saved)) and run(
                "prepare_restore", lambda: write(working, updated, truncate=True)
            ):
                run(
                    "restore",
                    lambda: write(working, storage._read_file(saved), truncate=True),
                )
        finally:
            for item in sorted(owned):

                def cleanup(item=item):
                    try:
                        smbclient.remove(str(item))
                    except OSError as error:
                        if error.errno != errno.ENOENT:
                            raise

                run(f"cleanup:{item.name}", cleanup)
    return {"probe": prefix, "steps": steps}
