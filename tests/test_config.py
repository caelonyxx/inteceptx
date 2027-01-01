import json

import pytest

from interceptx.core.config import AppConfig, load_config, save_config


def test_defaults_are_loopback_and_interception_disabled():
    config = AppConfig()
    assert config.proxy_host == "127.0.0.1"
    assert config.intercept_enabled is False


def test_non_loopback_bind_is_rejected():
    with pytest.raises(ValueError, match="loopback"):
        AppConfig(proxy_host="0.0.0.0")


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_invalid_ports_are_rejected(port):
    with pytest.raises(ValueError, match="proxy_port"):
        AppConfig(proxy_port=port)


def test_config_round_trip(tmp_path):
    path = tmp_path / "nested" / "config.json"
    original = AppConfig(proxy_port=9090, max_history_entries=5000)
    save_config(original, path)
    assert load_config(path) == original


def test_unknown_config_keys_are_rejected(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"unsafe_option": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown configuration keys"):
        load_config(path)


def test_malformed_json_is_reported(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="Could not read configuration"):
        load_config(path)


def test_wrong_config_types_are_rejected(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"proxy_port": "8080"}), encoding="utf-8")
    with pytest.raises(ValueError, match="proxy_port must be an integer"):
        load_config(path)


def test_windows_config_path_does_not_require_os_uname(monkeypatch, tmp_path):
    import interceptx.core.config as config_module

    monkeypatch.setattr(config_module.sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    assert config_module.config_path() == tmp_path / "Roaming" / "InterceptX" / "config.json"


def test_saved_config_has_restrictive_permissions_on_posix(tmp_path):
    import os
    import stat

    if os.name == "nt":
        pytest.skip("POSIX permission bits are not available on Windows")
    path = tmp_path / "private" / "config.json"
    save_config(AppConfig(), path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700



def test_dns_resolved_localhost_is_not_accepted_as_a_bind_address():
    with pytest.raises(ValueError, match="loopback"):
        AppConfig(proxy_host="localhost")
