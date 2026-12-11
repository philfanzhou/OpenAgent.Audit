"""Administrator session policy: 30-minute unlock, 10-minute cooldown.

The console can decrypt conversations, so the privileged window is bounded
and re-arming it is deliberately inconvenient:

* an unlock lasts 30 minutes and then the session falls back to an ordinary
  user automatically — even if the browser never sends another request. The
  console mirrors the deadline: it shows a countdown, announces the expiry in
  a dialog and asks for a page refresh;
* once it ends (timeout *or* explicit logout) the same account cannot unlock
  again for 10 minutes.
"""

from __future__ import annotations

import dataclasses
import time

import pytest

from openagent_audit.config import Settings
from openagent_audit.services.auth import (
    ROLE_ADMIN,
    ROLE_USER,
    LoginThrottle,
    Principal,
    SessionStore,
)


class TestLoginThrottle:
    def test_locks_after_repeated_failures(self):
        throttle = LoginThrottle(max_failures=3, lockout_seconds=30.0)
        key = "admin:alice"
        for _ in range(3):
            throttle.record_failure(key)
        assert throttle.retry_after(key) > 0

    def test_unlocks_when_the_lockout_expires(self):
        throttle = LoginThrottle(max_failures=1, lockout_seconds=0.05)
        throttle.record_failure("k")
        assert throttle.retry_after("k") > 0
        time.sleep(0.06)
        assert throttle.retry_after("k") == 0

    def test_success_resets_the_counter(self):
        throttle = LoginThrottle(max_failures=3, lockout_seconds=30.0)
        for _ in range(2):
            throttle.record_failure("k")
        throttle.record_success("k")
        throttle.record_failure("k")
        assert throttle.retry_after("k") == 0

    def test_keys_are_independent(self):
        throttle = LoginThrottle(max_failures=1, lockout_seconds=30.0)
        throttle.record_failure("admin:alice")
        assert throttle.retry_after("admin:bob") == 0


class TestIdleExpiry:
    def test_platform_session_expires_after_idle_not_absolute_lifetime(self):
        """The documented 8-hour window is idle time: an active session must
        survive past 8h-from-login, an abandoned one must not."""
        store = SessionStore(idle_seconds=3600)
        session = store.create(Principal("alice", ROLE_USER))
        # Simulate 9 hours since login with regular activity.
        for _ in range(10):
            session = dataclasses.replace(session, last_seen=time.time())
            store._sessions[session.token] = session
            store.get(session.token)
        assert store.get(session.token) is not None

    def test_abandoned_platform_session_expires(self):
        store = SessionStore(idle_seconds=3600)
        session = store.create(Principal("alice", ROLE_USER))
        store._sessions[session.token] = dataclasses.replace(
            session, last_seen=time.time() - 3601
        )
        assert store.get(session.token) is None

    def test_test_account_is_absolute_one_hour(self):
        store = SessionStore(test_session_seconds=3600)
        session = store.create(Principal("tester", ROLE_USER, ephemeral=True))
        # Actively used, but past the absolute window from login.
        store._sessions[session.token] = dataclasses.replace(
            session, last_seen=time.time()
        )
        session = store._sessions[session.token]
        store._sessions[session.token] = dataclasses.replace(
            session, created_at=time.time() - 3601
        )
        assert store.get(session.token) is None


class TestUnlockWindow:
    def test_default_window_is_thirty_minutes(self):
        assert Settings().admin_session_minutes == 30
        assert Settings.from_env({}).admin_session_minutes == 30

    def test_default_cooldown_is_ten_minutes(self):
        assert Settings().admin_cooldown_minutes == 10

    def test_session_store_defaults_match_the_policy(self):
        store = SessionStore()
        assert store.admin_unlock_seconds == 30 * 60
        assert store.admin_cooldown_seconds == 600

    def test_unlock_expires_and_downgrades(self):
        store = SessionStore(admin_unlock_seconds=0)
        session = store.create(Principal("alice", ROLE_USER))
        store.grant_admin(session.token)

        current = store.get(session.token)

        assert current is not None
        assert current.principal.role == ROLE_USER
        assert current.is_admin_unlocked() is False

    def test_unlock_is_still_live_within_the_window(self):
        store = SessionStore(admin_unlock_seconds=300)
        session = store.create(Principal("alice", ROLE_USER))
        store.grant_admin(session.token)

        current = store.get(session.token)

        assert current.principal.role == ROLE_ADMIN
        assert current.is_admin_unlocked() is True
        # roughly the configured window remains
        assert 290 <= (current.admin_until - time.time()) <= 300


class TestCooldown:
    def test_cannot_rearm_during_cooldown(self):
        store = SessionStore(admin_unlock_seconds=300, admin_cooldown_seconds=600)
        session = store.create(Principal("alice", ROLE_USER))
        store.grant_admin(session.token)
        store.revoke_admin(session.token)

        assert store.admin_cooldown_remaining("alice") > 0
        assert store.grant_admin(session.token) is None
        assert store.get(session.token).principal.role == ROLE_USER

    def test_cooldown_starts_on_timeout_too(self):
        """An expired unlock must also lock the account, not just logout."""
        store = SessionStore(admin_unlock_seconds=0, admin_cooldown_seconds=600)
        session = store.create(Principal("alice", ROLE_USER))
        store.grant_admin(session.token)

        store.get(session.token)  # triggers the expiry path

        assert store.admin_cooldown_remaining("alice") > 0
        assert store.grant_admin(session.token) is None

    def test_cooldown_is_per_account(self):
        store = SessionStore(admin_unlock_seconds=300, admin_cooldown_seconds=600)
        alice = store.create(Principal("alice", ROLE_USER))
        bob = store.create(Principal("bob", ROLE_USER))

        store.grant_admin(alice.token)
        store.revoke_admin(alice.token)

        assert store.admin_cooldown_remaining("alice") > 0
        assert store.admin_cooldown_remaining("bob") == 0
        assert store.grant_admin(bob.token) is not None

    def test_rearm_allowed_after_cooldown(self):
        store = SessionStore(admin_unlock_seconds=300, admin_cooldown_seconds=600)
        session = store.create(Principal("alice", ROLE_USER))
        store.grant_admin(session.token)
        store.revoke_admin(session.token)

        # simulate the cooldown having elapsed
        store._admin_ended_at["alice"] = time.time() - 601

        assert store.admin_cooldown_remaining("alice") == 0
        assert store.grant_admin(session.token) is not None


class TestUnlockDeadlineOverHttp:
    """The console mirrors the server-side deadline from two fields, so the
    browser closes the administrator window at the same instant the server
    does and can tell the user why."""

    @pytest.fixture()
    def client(self, api_client):
        api_client.post("/ui/login", data={"token": "tok-alice"}, follow_redirects=False)
        return api_client

    def test_login_reports_how_long_the_unlock_lasts(self, client):
        body = client.post(
            "/v1/admin/login", json={"username": "admin", "password": "admin@123456"}
        ).json()

        assert body["is_admin"] is True
        assert body["expires_in"] == 30 * 60
        assert body["admin_session_minutes"] == 30

    def test_me_reports_the_remaining_seconds_while_unlocked(self, client):
        client.post("/v1/admin/login", json={"username": "admin", "password": "admin@123456"})

        me = client.get("/v1/me").json()

        assert me["is_admin"] is True
        assert 30 * 60 - 5 <= me["admin_expires_in"] <= 30 * 60
        assert me["admin_session_minutes"] == 30

    def test_me_closes_the_window_when_the_deadline_passes(self, client, container):
        client.post("/v1/admin/login", json={"username": "admin", "password": "admin@123456"})
        # Let the deadline pass (the console's timer would fire about now).
        with container.sessions._lock:
            for token, session in container.sessions._sessions.items():
                container.sessions._sessions[token] = dataclasses.replace(
                    session, admin_until=time.time() - 1
                )

        me = client.get("/v1/me").json()

        assert me["is_admin"] is False, "the unlock is forced closed at the deadline"
        assert me["admin_expires_in"] is None
        assert client.get("/v1/audit-log").status_code == 403

    def test_me_has_no_deadline_for_an_ordinary_user(self, client):
        me = client.get("/v1/me").json()

        assert me["is_admin"] is False
        assert me["admin_expires_in"] is None



class TestCooldownOverHttp:
    @pytest.fixture()
    def client(self, api_client):
        api_client.post("/ui/login", data={"token": "tok-alice"}, follow_redirects=False)
        return api_client

    def test_second_login_is_blocked_after_logout(self, client):
        ok = client.post(
            "/ui/admin/login",
            data={"username": "admin", "password": "admin@123456"},
            follow_redirects=False,
        )
        assert ok.status_code == 302

        client.post("/ui/admin/logout", follow_redirects=False)

        blocked = client.post(
            "/ui/admin/login",
            data={"username": "admin", "password": "admin@123456"},
            follow_redirects=False,
        )
        assert blocked.status_code == 429
        assert "等待" in blocked.text

    def test_blocked_attempt_is_recorded(self, client, container):
        client.post(
            "/ui/admin/login",
            data={"username": "admin", "password": "admin@123456"},
            follow_redirects=False,
        )
        client.post("/ui/admin/logout", follow_redirects=False)
        client.post(
            "/ui/admin/login",
            data={"username": "admin", "password": "admin@123456"},
            follow_redirects=False,
        )

        actions = [e.action for e in container.db.iter_audit()]
        assert "ADMIN_LOGIN_BLOCKED" in actions
        entry = [e for e in container.db.iter_audit() if e.action == "ADMIN_LOGIN_BLOCKED"][-1]
        assert entry.detail["reason"] == "cooldown"
        assert entry.detail["retry_after_seconds"] > 0

    def test_json_endpoint_also_enforces_cooldown(self, client):
        client.post(
            "/v1/admin/login", json={"username": "admin", "password": "admin@123456"}
        )
        client.post("/v1/admin/logout")

        resp = client.post(
            "/v1/admin/login", json={"username": "admin", "password": "admin@123456"}
        )

        assert resp.status_code == 429

    def test_logout_immediately_drops_privileges(self, client, container):
        client.post(
            "/ui/admin/login",
            data={"username": "admin", "password": "admin@123456"},
            follow_redirects=False,
        )
        client.post("/ui/admin/logout", follow_redirects=False)

        assert client.get("/v1/audit-log").status_code == 403
