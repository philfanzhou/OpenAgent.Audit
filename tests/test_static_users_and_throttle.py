"""Static username/password accounts and the login brute-force throttle.

Two features, one file because they meet at the login endpoints:

* **AUDIT_STATIC_USERS** — local ``username:password:role`` accounts. Unlike
  the ephemeral test account they are ordinary users: normal session length
  and eligible for the admin step-up. On a name collision with the test
  account the test account wins (backwards compatibility).
* **LoginThrottle** — 3 consecutive failures freeze the key for 5 minutes
  (configurable via ``AUDIT_LOGIN_MAX_FAILURES`` / ``AUDIT_LOGIN_LOCKOUT_SECONDS``).
  It covers every login path: test account, static users, token logins and
  the administrator step-up. During the freeze even correct credentials are
  refused with 429; a success clears the count.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from openagent_audit.config import Settings, StaticUserEntry
from openagent_audit.services.audit_api import build_container, create_audit_app
from openagent_audit.services.auth import (
    ROLE_USER,
    IdentityResolver,
    LoginThrottle,
    Principal,
    SessionStore,
    login_token_key,
)
from tests.conftest import PASSPHRASE

# ---------------------------------------------------------------------------
# Configuration parsing
# ---------------------------------------------------------------------------


class TestStaticUsersConfig:
    def test_default_is_empty(self):
        assert Settings().static_users == ()
        assert Settings.from_env({}).static_users == ()

    def test_parses_multiple_entries(self):
        s = Settings.from_env({"AUDIT_STATIC_USERS": "alice:pw-a:user,bob:pw-b:user"})
        assert tuple(u.username for u in s.static_users) == ("alice", "bob")
        assert all(u.password for u in s.static_users)
        assert all(u.role == "user" for u in s.static_users)

    def test_blank_entries_are_skipped(self):
        s = Settings.from_env({"AUDIT_STATIC_USERS": "alice:pw:user,, "})
        assert len(s.static_users) == 1

    def test_wrong_format_is_rejected(self):
        with pytest.raises(ValueError, match="username:password:role"):
            Settings.from_env({"AUDIT_STATIC_USERS": "alice:pw"})

    def test_duplicate_usernames_are_rejected(self):
        with pytest.raises(ValueError, match="more than once"):
            Settings.from_env({"AUDIT_STATIC_USERS": "alice:p1:user,alice:p2:user"})

    def test_empty_username_or_password_is_rejected(self):
        with pytest.raises(ValueError, match="non-empty"):
            Settings.from_env({"AUDIT_STATIC_USERS": ":pw:user"})
        with pytest.raises(ValueError, match="non-empty"):
            Settings.from_env({"AUDIT_STATIC_USERS": "alice::user"})

    def test_admin_role_is_rejected(self):
        with pytest.raises(ValueError, match="always 'user'"):
            Settings.from_env({"AUDIT_STATIC_USERS": "alice:pw:admin"})

    def test_password_is_never_rendered(self):
        entry = StaticUserEntry("alice", "super-secret", "user")
        assert "super-secret" not in repr(entry)
        assert "super-secret" not in repr(Settings(static_users=(entry,)))


class TestThrottleConfig:
    def test_defaults(self):
        s = Settings()
        assert s.login_max_failures == 3
        assert s.login_lockout_seconds == 300
        assert Settings.from_env({}).login_lockout_seconds == 300

    def test_env_overrides(self):
        s = Settings.from_env(
            {"AUDIT_LOGIN_MAX_FAILURES": "5", "AUDIT_LOGIN_LOCKOUT_SECONDS": "60"}
        )
        assert s.login_max_failures == 5
        assert s.login_lockout_seconds == 60

    @pytest.mark.parametrize("raw", ["0", "-1"])
    def test_non_positive_failure_cap_is_rejected(self, raw):
        with pytest.raises(ValueError, match="AUDIT_LOGIN_MAX_FAILURES"):
            Settings.from_env({"AUDIT_LOGIN_MAX_FAILURES": raw})

    @pytest.mark.parametrize("raw", ["0", "-1", "90000"])
    def test_out_of_range_lockout_is_rejected(self, raw):
        with pytest.raises(ValueError, match="AUDIT_LOGIN_LOCKOUT_SECONDS"):
            Settings.from_env({"AUDIT_LOGIN_LOCKOUT_SECONDS": raw})


# ---------------------------------------------------------------------------
# LoginThrottle unit behaviour
# ---------------------------------------------------------------------------


class TestLoginThrottle:
    def _throttle(self, *, failures=3, lockout=300.0, clock=None):
        kwargs = {"max_failures": failures, "lockout_seconds": lockout}
        if clock is not None:
            kwargs["clock"] = clock
        return LoginThrottle(**kwargs)

    def test_three_failures_trigger_the_freeze(self):
        t = self._throttle()
        assert t.record_failure("alice") == 0
        assert t.record_failure("alice") == 0
        assert t.record_failure("alice") == 300  # the third one freezes

    def test_frozen_key_reports_a_remaining_wait(self):
        t = self._throttle()
        for _ in range(3):
            t.record_failure("alice")

        remaining = t.locked_for("alice")
        assert 0 < remaining <= 300

    def test_other_keys_are_unaffected(self):
        t = self._throttle()
        for _ in range(3):
            t.record_failure("alice")
        assert t.locked_for("bob") == 0

    def test_success_clears_the_count(self):
        t = self._throttle()
        t.record_failure("alice")
        t.record_failure("alice")
        t.record_success("alice")
        # the count restarted from zero: THREE more failures are needed
        assert t.record_failure("alice") == 0
        assert t.record_failure("alice") == 0
        assert t.record_failure("alice") == 300

    def test_freeze_expires_and_the_count_restarts(self):
        now = 1000.0
        t = self._throttle(clock=lambda: now)
        for _ in range(3):
            t.record_failure("alice")
        assert t.locked_for("alice") > 0

        now += 301  # past the freeze
        assert t.locked_for("alice") == 0
        # the count restarted from zero: one failure is not enough to re-freeze
        assert t.record_failure("alice") == 0

    def test_failures_during_a_freeze_do_not_extend_it(self):
        now = 1000.0
        t = self._throttle(clock=lambda: now)
        for _ in range(3):
            t.record_failure("alice")

        now += 100
        t.record_failure("alice")  # refused upstream; no extension
        assert t.locked_for("alice") <= 201

    def test_token_key_is_a_hashed_fingerprint(self):
        key = login_token_key("tok-alice")
        assert key.startswith("token:")
        assert "tok-alice" not in key
        assert len(key) == len("token:") + 16
        # stable for the same token, distinct for different tokens
        assert login_token_key("tok-alice") == key
        assert login_token_key("tok-bob") != key


# ---------------------------------------------------------------------------
# IdentityResolver: static users and the test-account priority
# ---------------------------------------------------------------------------


def _settings(**overrides) -> Settings:
    base = dict(
        static_users=(
            StaticUserEntry("alice", "pw-alice", "user"),
            StaticUserEntry("bob", "pw-bob", "user"),
        )
    )
    base.update(overrides)
    return Settings(**base)


class TestStaticUserResolution:
    def test_valid_credentials_produce_a_normal_user(self):
        principal = IdentityResolver(_settings()).resolve_static_user("alice", "pw-alice")

        assert principal is not None
        assert principal.username == "alice"
        assert principal.role == ROLE_USER
        # The whole point of static users: NOT the ephemeral test account.
        assert principal.ephemeral is False
        assert principal.can_step_up_to_admin is True

    def test_wrong_password_is_rejected(self):
        assert IdentityResolver(_settings()).resolve_static_user("alice", "nope") is None

    def test_unknown_username_is_rejected(self):
        assert IdentityResolver(_settings()).resolve_static_user("carol", "pw-alice") is None

    def test_no_static_users_configured(self):
        assert IdentityResolver(Settings()).resolve_static_user("alice", "pw") is None

    def test_blank_input_is_a_wrong_login_not_a_crash(self):
        assert IdentityResolver(_settings()).resolve_static_user("", "") is None

    def test_static_user_session_uses_the_normal_idle_window(self):
        """A static user is NOT subject to the test account's one hour."""
        import time

        store = SessionStore(test_session_seconds=3600, idle_seconds=8 * 3600)
        session = store.create(Principal("alice", ROLE_USER))

        store._sessions[session.token] = type(session)(
            token=session.token,
            principal=session.principal,
            created_at=time.time() - 7200,
        )
        assert store.get(session.token) is not None


class TestTestAccountPriority:
    """A name configured as BOTH test account and static user: test wins."""

    def _resolver(self):
        return IdentityResolver(
            _settings(
                static_users=(StaticUserEntry("test", "static-pw", "user"),),
                test_username="test",
                test_password="test@123456",
            )
        )

    def test_test_account_credentials_win(self):
        principal = self._resolver().resolve_password_account("test", "test@123456")
        assert principal is not None
        assert principal.ephemeral is True  # the test account, not the static user

    def test_colliding_name_with_the_static_password_signs_in_as_static(self):
        # 优先级是“解析顺序”：测试账号先查。凭据不匹配时静态账号仍然
        # 可用（同一用户名、静态密码 → 静态身份，非 ephemeral）。
        principal = self._resolver().resolve_password_account("test", "static-pw")
        assert principal is not None
        assert principal.ephemeral is False
        assert principal.username == "test"

    def test_unrelated_static_user_still_works(self):
        resolver = IdentityResolver(
            _settings(
                static_users=(
                    StaticUserEntry("test", "static-pw", "user"),
                    StaticUserEntry("alice", "pw-alice", "user"),
                ),
                test_username="test",
                test_password="test@123456",
            )
        )
        principal = resolver.resolve_password_account("alice", "pw-alice")
        assert principal is not None
        assert principal.ephemeral is False


# ---------------------------------------------------------------------------
# End-to-end through the login endpoints
# ---------------------------------------------------------------------------


class TestStaticUserLoginEndpoints:
    def _client(self, tmp_path, keypair, **overrides):
        from openagent_audit.config import UserEntry

        public_pem, private_pem = keypair
        (tmp_path / "pub.pem").write_bytes(public_pem)
        (tmp_path / "priv.pem").write_bytes(private_pem)
        settings = Settings(
            audit_db_url=f"sqlite:///{tmp_path / 'static.db'}",
            users=(UserEntry("tok-carol", "carol", "user"),),
            static_users=(StaticUserEntry("alice", "pw-alice", "user"),),
            public_key_path=str(tmp_path / "pub.pem"),
            local_private_key_path=str(tmp_path / "priv.pem"),
            local_private_key_passphrase=PASSPHRASE.decode(),
            object_store="local",
            object_store_root=str(tmp_path / "obj"),
            **overrides,
        )
        container = build_container(settings)
        return TestClient(create_audit_app(container), follow_redirects=False), container

    def test_spa_login_accepts_a_static_user(self, tmp_path, keypair):
        client, _ = self._client(tmp_path, keypair)

        resp = client.post(
            "/console/api/login/test", json={"username": "alice", "password": "pw-alice"}
        )

        assert resp.status_code == 200
        assert resp.json() == {"username": "alice", "role": "user"}
        assert client.get("/v1/me").json()["can_step_up_to_admin"] is True

    def test_form_login_accepts_a_static_user(self, tmp_path, keypair):
        client, _ = self._client(tmp_path, keypair)

        resp = client.post(
            "/ui/login", data={"username": "alice", "password": "pw-alice"}
        )

        assert resp.status_code == 302
        assert resp.headers["location"] == "/ui/sessions"
        assert client.get("/v1/me").json()["username"] == "alice"

    def test_static_login_is_audited_as_static_user(self, tmp_path, keypair):
        client, container = self._client(tmp_path, keypair)
        client.post("/console/api/login/test", json={"username": "alice", "password": "pw-alice"})

        entry = [e for e in container.db.iter_audit() if e.action == "LOGIN"][-1]
        assert entry.actor == "alice"
        assert entry.detail["via"] == "static-user"
        assert entry.detail["ephemeral"] is False

    def test_static_user_may_step_up_to_admin(self, tmp_path, keypair):
        client, _ = self._client(
            tmp_path, keypair, admin_username="admin", admin_password="admin@123456"
        )
        client.post("/console/api/login/test", json={"username": "alice", "password": "pw-alice"})

        resp = client.post(
            "/v1/admin/login", json={"username": "admin", "password": "admin@123456"}
        )

        assert resp.status_code == 200
        assert client.get("/v1/me").json()["is_admin"] is True

    def test_wrong_static_password_is_generic(self, tmp_path, keypair):
        client, _ = self._client(tmp_path, keypair)

        resp = client.post(
            "/console/api/login/test", json={"username": "alice", "password": "nope"}
        )

        assert resp.status_code == 401
        # 不区分“用户不存在”与“密码错误”。
        assert resp.json()["detail"] == "账号或密码不正确。"


class TestLoginLockoutEndpoints:
    def _client(self, tmp_path, keypair, **overrides):
        from openagent_audit.config import UserEntry

        public_pem, private_pem = keypair
        (tmp_path / "pub.pem").write_bytes(public_pem)
        (tmp_path / "priv.pem").write_bytes(private_pem)
        settings = Settings(
            audit_db_url=f"sqlite:///{tmp_path / 'lock.db'}",
            users=(UserEntry("tok-alice", "alice", "user"),),
            static_users=(StaticUserEntry("alice", "pw-alice", "user"),),
            test_username="test",
            test_password="test@123456",
            admin_username="admin",
            admin_password="admin@123456",
            public_key_path=str(tmp_path / "pub.pem"),
            local_private_key_path=str(tmp_path / "priv.pem"),
            local_private_key_passphrase=PASSPHRASE.decode(),
            object_store="local",
            object_store_root=str(tmp_path / "obj"),
            **overrides,
        )
        container = build_container(settings)
        return TestClient(create_audit_app(container), follow_redirects=False), container

    def test_three_failures_then_429_even_with_correct_credentials(self, tmp_path, keypair):
        client, _ = self._client(tmp_path, keypair)

        for _ in range(3):
            assert client.post(
                "/console/api/login/test", json={"username": "alice", "password": "nope"}
            ).status_code == 401

        frozen = client.post(
            "/console/api/login/test", json={"username": "alice", "password": "pw-alice"}
        )
        assert frozen.status_code == 429
        assert "次数过多" in frozen.json()["detail"]  # upstream wording: 管理员密码错误次数过多

    def test_form_login_is_frozen_too(self, tmp_path, keypair):
        client, _ = self._client(tmp_path, keypair)
        for _ in range(3):
            client.post("/ui/login", data={"username": "alice", "password": "nope"})

        page = client.post("/ui/login", data={"username": "alice", "password": "pw-alice"})

        assert page.status_code == 429
        assert "登录失败次数过多" in page.text

    def test_success_clears_the_counter(self, tmp_path, keypair):
        client, _ = self._client(tmp_path, keypair)
        for _ in range(2):
            client.post("/console/api/login/test", json={"username": "alice", "password": "nope"})

        assert client.post(
            "/console/api/login/test", json={"username": "alice", "password": "pw-alice"}
        ).status_code == 200
        # counter restarted: two fresh failures do not freeze
        for _ in range(2):
            client.post("/console/api/login/test", json={"username": "alice", "password": "nope"})
        assert client.post(
            "/console/api/login/test", json={"username": "alice", "password": "nope"}
        ).status_code == 401

    def test_token_failures_count_against_the_token_key(self, tmp_path, keypair):
        client, _ = self._client(tmp_path, keypair)

        # The key is the (hashed) token itself, so a bad token only freezes
        # that exact token — three failures, then the same token is 429 even
        # though a *different* valid token still signs in normally.
        for _ in range(3):
            resp = client.post("/ui/login", data={"token": "bad-token"})
            assert resp.status_code == 401

        frozen = client.post("/ui/login", data={"token": "bad-token"})
        assert frozen.status_code == 429
        assert "登录失败次数过多" in frozen.text

        # a different token is unaffected (and valid)
        ok = client.post("/ui/login", data={"token": "tok-alice"})
        assert ok.status_code == 302

    def test_admin_step_up_failures_freeze_the_admin_account(self, tmp_path, keypair):
        client, _ = self._client(tmp_path, keypair)
        # sign in as the static user first (admin step-up needs a session)
        client.post("/console/api/login/test", json={"username": "alice", "password": "pw-alice"})

        for _ in range(3):
            resp = client.post(
                "/v1/admin/login", json={"username": "admin", "password": "wrong"}
            )
            assert resp.status_code == 401

        # even the CORRECT admin password is refused during the freeze
        frozen = client.post(
            "/v1/admin/login", json={"username": "admin", "password": "admin@123456"}
        )
        assert frozen.status_code == 429
        assert "次数过多" in frozen.json()["detail"]  # upstream wording: 管理员密码错误次数过多

    def test_lockout_is_audited(self, tmp_path, keypair):
        client, container = self._client(tmp_path, keypair)
        for _ in range(3):
            client.post("/console/api/login/test", json={"username": "alice", "password": "nope"})

        actions = [e.action for e in container.db.iter_audit()]
        assert "LOGIN_LOCKED" in actions

    def test_configurable_via_settings(self, tmp_path, keypair):
        # max_failures=2, lockout long enough to survive the test
        client, _ = self._client(
            tmp_path, keypair, login_max_failures=2, login_lockout_seconds=3600
        )
        for _ in range(2):
            client.post("/console/api/login/test", json={"username": "alice", "password": "nope"})

        frozen = client.post(
            "/console/api/login/test", json={"username": "alice", "password": "pw-alice"}
        )
        assert frozen.status_code == 429
