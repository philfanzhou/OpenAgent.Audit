"""Settings parsing."""

from __future__ import annotations

import pytest

from openagent_audit.config import Settings


def test_parse_users_roundtrip():
    s = Settings.from_env({"AUDIT_USERS": "tok1:alice:user,tok2:bob:user"})
    assert len(s.users) == 2
    assert s.user_for_token("tok1").username == "alice"
    assert s.user_for_token("tok1").role == "user"
    assert s.user_for_token("tok2").role == "user"
    assert s.user_for_token("nope") is None


def test_parse_users_rejects_bad_entries():
    with pytest.raises(ValueError):
        Settings.from_env({"AUDIT_USERS": "tok1:alice:hacker"})
    with pytest.raises(ValueError):
        Settings.from_env({"AUDIT_USERS": "tok1-alice"})


def test_defaults_are_conservative():
    s = Settings.from_env({})
    assert s.trace_retention_days == 90
    assert s.reveal_ttl_minutes == 60
    assert s.auth_provider == "static"
    assert s.auth_introspect_url == ""
    assert s.pii_backend == "rules"
    assert s.loki_url == ""  # fan-out disabled unless configured
    assert s.decrypt_svc_url == ""


def test_gateway_defaults_match_direct_settings_and_environment():
    direct = Settings()
    from_env = Settings.from_env({})
    assert direct.gateway_user_attrs[0] == "openagent.username"
    assert direct.gateway_user_attrs == from_env.gateway_user_attrs
    assert direct.gateway_session_attrs == from_env.gateway_session_attrs
    assert direct.gateway_agent_attrs == from_env.gateway_agent_attrs
    assert direct.gateway_content_prefixes == from_env.gateway_content_prefixes


def test_env_overrides():
    s = Settings.from_env({
        "AUDIT_ENV": "production",
        "AUDIT_SERVICE_TOKEN": "real-token-1",
        "AUDIT_DECRYPT_SVC_URL": "http://decrypt:8101",
        "LOKI_URL": "http://loki:3100",
        "AUDIT_TRACE_RETENTION_DAYS": "180",
        "AUDIT_REVEAL_TTL_MINUTES": "5",
    })
    assert s.env == "production"
    assert s.decrypt_svc_url == "http://decrypt:8101"
    assert s.loki_url == "http://loki:3100"
    assert s.trace_retention_days == 180
    assert s.reveal_ttl_minutes == 5


def test_production_env_rejects_default_service_token():
    with pytest.raises(ValueError, match="AUDIT_SERVICE_TOKEN"):
        Settings.from_env({"AUDIT_ENV": "production"})
    with pytest.raises(ValueError, match="AUDIT_SERVICE_TOKEN"):
        Settings.from_env({"AUDIT_ENV": "production", "AUDIT_SERVICE_TOKEN": ""})
    # dev and local keep the default for convenience.
    assert Settings.from_env({"AUDIT_ENV": "dev"}).service_token == "dev-service-token"
    assert Settings.from_env({"AUDIT_ENV": "local"}).service_token == "dev-service-token"


def test_sqlite_path_resolution(tmp_path):
    from openagent_audit.config import sqlite_path_from_url

    path = sqlite_path_from_url(f"sqlite:///{tmp_path}/x/audit.db")
    assert path == tmp_path / "x" / "audit.db"
    assert path.parent.exists()
    with pytest.raises(ValueError):
        sqlite_path_from_url("postgresql://host/db")
