from pathlib import Path

import pytest

from mihomo_mcp.config import Settings


@pytest.fixture
def config_bytes():
    return (Path(__file__).parent / "fixtures" / "config.yaml").read_bytes()


@pytest.fixture
def merged_config_bytes():
    return (Path(__file__).parent / "fixtures" / "merged.yaml").read_bytes()


@pytest.fixture
def settings(tmp_path):
    return Settings(
        _env_file=None,
        mihomo_api_url="http://mihomo.test",
        mihomo_api_secret="controller-secret",
        smb_host="nas",
        smb_share="config",
        smb_username="service",
        smb_password="smb-secret",
        smb_config_path="mihomo/config.yaml",
        mihomo_remote_config_path="/etc/mihomo/config.yaml",
        backup_dir=tmp_path / "backups",
        state_dir=tmp_path / "state",
        enable_config_writes=True,
        enable_runtime_writes=True,
    )
