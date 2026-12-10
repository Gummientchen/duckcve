import pytest

from duckcve import cli
from duckcve.config import AuthMode, Settings, get_settings


def test_empty_api_keys_mean_unset() -> None:
    settings = Settings(auth_mode=AuthMode.NONE, github_token="", nvd_api_key="  ")
    assert settings.github_token is None
    assert settings.nvd_api_key is None
    assert Settings(auth_mode=AuthMode.NONE, github_token="abc").github_token is not None


def test_cli_explains_a_missing_auth_mode(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("DUCKCVE_AUTH_MODE", raising=False)
    monkeypatch.setenv("DUCKCVE_TRUSTED_PROXIES", "nonsense")
    get_settings.cache_clear()
    try:
        assert cli.main(["token", "list"]) == 2
    finally:
        get_settings.cache_clear()
    err = capsys.readouterr().err
    assert "DUCKCVE_AUTH_MODE: required: 'proxy'" in err
    assert "DUCKCVE_TRUSTED_PROXIES:" in err
    assert "Traceback" not in err
