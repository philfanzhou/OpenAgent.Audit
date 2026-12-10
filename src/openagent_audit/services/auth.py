"""Audit-plane identity and authorization (two roles only).

The audit plane is an internal IT tool: the people who use it are staff who
occasionally need to inspect a conversation. That shape needs exactly two
roles, not a workflow system:

``user``
    Anyone the OpenAgent platform vouches for. Can open the console and read
    masked conversations. Cannot see plaintext, ever.

``admin``
    Reached by typing the administrator credentials *from inside* a signed-in
    user session, not by holding a privileged token. An admin can click a
    masked value to reveal its original text. Every reveal is written to the
    append-only audit log before the plaintext is returned.

Why admin is a step-up and not a token
--------------------------------------
The platform hands out tokens for ordinary staff. If an admin token existed,
holding it would be enough to decrypt production conversations — and
distributing such a token defeats the point of masking. A step-up password
means the privileged capability lives behind something the operator must know
and type, inside a session that is already attributed to a real user, and the
unlock is bounded in time.

The plaintext path
------------------
Reveal does not create a "restore request" that another person must approve.
It is a single action: the admin clicks the placeholder, the server logs
``ENTITY_REVEALED`` (actor, time, entity) and then returns the decrypted value.
The audit log is append-only and hash-chained (see vault/hashchain.py), so the
record cannot be silently altered or removed afterwards.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import secrets
import threading
import time
from dataclasses import dataclass, replace
from typing import Protocol

import httpx

from openagent_audit.config import Settings, UserEntry
from openagent_audit.tls import httpx_tls_kwargs

ROLE_USER = "user"
ROLE_ADMIN = "admin"

# The only two roles. Kept as a tuple so tests and callers can iterate it.
ROLES = (ROLE_USER, ROLE_ADMIN)

# Permission names are intentionally few: the model has two levels of access.
VIEW_MASKED = "view_masked"       # read masked conversations
REVEAL_PLAINTEXT = "reveal"       # click a mask to see the original
VIEW_AUDIT_LOG = "view_audit_log"
VIEW_METRICS = "view_metrics"

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    # Ordinary staff: masked data only.
    ROLE_USER: frozenset({VIEW_MASKED}),
    # IT administrators: everything, including reveal.
    ROLE_ADMIN: frozenset({VIEW_MASKED, REVEAL_PLAINTEXT, VIEW_AUDIT_LOG, VIEW_METRICS}),
}

PERMISSION_LABELS: dict[str, str] = {
    VIEW_MASKED: "审计会话查看（掩码视图）",
    REVEAL_PLAINTEXT: "查看原文（解密）",
    VIEW_AUDIT_LOG: "审计日志查看",
    VIEW_METRICS: "运行指标查看",
}

ROLE_LABELS: dict[str, str] = {
    ROLE_USER: "普通用户",
    ROLE_ADMIN: "管理员",
}


@dataclass(frozen=True)
class Principal:
    """An authenticated caller.

    ``username`` is who they are — from the OpenAgent platform, or the local
    test account. ``role`` is what they may do. ``via_admin_login`` records
    that the role was granted by an explicit administrator login rather than
    carried by the incoming identity, so the audit log can distinguish
    "staff browsing" from "administrator stepped up".

    ``ephemeral`` marks the local test account. It exists only so the console
    can be exercised when the platform is not forwarding an identity, and it
    is deliberately unable to escalate: see :meth:`can_step_up_to_admin`.
    """

    username: str
    role: str
    via_admin_login: bool = False
    ephemeral: bool = False

    def can(self, permission: str) -> bool:
        return permission in ROLE_PERMISSIONS.get(self.role, frozenset())

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    @property
    def can_step_up_to_admin(self) -> bool:
        """Whether this identity may unlock the administrator role.

        The test account never can. It exists so somebody can confirm the
        console renders; handing it the decryption path would turn a
        convenience login into a back door, especially because its password is
        documented in the deployment guide.
        """
        return not self.ephemeral


class AuthenticationError(Exception):
    pass


class AuthorizationError(Exception):
    pass


# How long a failed platform token lookup is remembered before the upstream
# is consulted again.
_NEGATIVE_CACHE_SECONDS = 5.0


class LoginThrottle:
    """In-process brute-force guard for password-backed logins.

    The admin cooldown only arms after a *successful* admin session ends, and
    PBKDF2 only slows each guess — without this, a failed password can be
    retried indefinitely (and every attempt appends an audit entry, an easy
    log-flooding vector). After ``max_failures`` consecutive failures the key
    is locked for ``lockout_seconds`` (doubling per further failure, capped).

    Per-process state: correct for the single-worker deployment the audit
    services run in (uvicorn default); document multi-worker deployments as
    needing one process per shared store.
    """

    def __init__(self, *, max_failures: int = 5, lockout_seconds: float = 30.0) -> None:
        self._max_failures = max_failures
        self._base_lockout = lockout_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, tuple[int, float]] = {}

    def _locked_until(self, failures: int, now: float) -> float:
        if failures < self._max_failures:
            return 0.0
        return now + min(
            self._base_lockout * (2 ** (failures - self._max_failures)), 900.0
        )

    def retry_after(self, key: str) -> float:
        """Seconds the key must still wait, 0 when login may be attempted."""
        with self._lock:
            failures, locked_until = self._failures.get(key, (0, 0.0))
            remaining = locked_until - time.monotonic()
            return remaining if remaining > 0 else 0.0

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            failures, _ = self._failures.get(key, (0, 0.0))
            failures += 1
            self._failures[key] = (failures, self._locked_until(failures, now))

    def record_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


def check(principal: Principal | None, permission: str) -> Principal:
    """Raise unless *principal* holds *permission*.

    Messages are written for an operator reading a browser, not a developer
    reading a stack trace, and deliberately carry no internal detail.
    """
    if principal is None:
        raise AuthenticationError(
            "认证失败：请先进入审计系统（访问令牌缺失或无效）。"
        )
    if not principal.can(permission):
        raise AuthorizationError(
            f"权限不足：当前身份「{ROLE_LABELS.get(principal.role, principal.role)}」"
            f"没有「{PERMISSION_LABELS.get(permission, permission)}」权限。"
            "查看原文需要管理员登录。"
        )
    return principal


# ---------------------------------------------------------------------------
# Session store
# ---------------------------------------------------------------------------


_SCHEME = "pbkdf2_sha256"

# Cost of one password hash. The KDF is deliberately slow, and the value is
# written into the stored hash string, so raising it only affects new hashes.
_PBKDF2_ITERATIONS = 210_000

# Upper bound accepted for an iteration count parsed out of a stored hash
# string, so a tampered value cannot ask for an unbounded amount of work.
_MAX_PBKDF2_ITERATIONS = 10_000_000

# Bytes of randomness per salt.
_SALT_BYTES = 16


def _hash_password(password: str, *, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def hash_admin_password(password: str, *, iterations: int = _PBKDF2_ITERATIONS) -> str:
    """Return a self-describing hash string suitable for AUDIT_ADMIN_PASSWORD_HASH.

    Format: ``pbkdf2_sha256$<iterations>$<salt-b64>$<hash-b64>``. Storing the
    hash instead of the password means a leaked environment file does not hand
    over decryption capability directly.
    """
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = _hash_password(password, salt=salt, iterations=iterations)

    return "$".join(
        (
            _SCHEME,
            str(iterations),
            base64.b64encode(salt).decode("ascii"),
            base64.b64encode(digest).decode("ascii"),
        )
    )


def verify_password_hash(stored: str, password: str) -> bool:
    """Check *password* against a hash produced by :func:`hash_admin_password`.

    A malformed ``AUDIT_ADMIN_PASSWORD_HASH`` must fail the login, not crash
    the endpoint: every step that can raise (including the PBKDF2 call, which
    rejects zero/negative and absurdly large iteration counts) sits inside
    the ``try``.
    """
    try:
        scheme, iterations_text, salt_b64, digest_b64 = stored.split("$")
        if scheme != _SCHEME:
            return False
        iterations = int(iterations_text)
        if not 1 <= iterations <= _MAX_PBKDF2_ITERATIONS:
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        candidate = _hash_password(password, salt=salt, iterations=iterations)
    except (ValueError, TypeError, OverflowError):
        return False

    return hmac.compare_digest(candidate, expected)


@dataclass(frozen=True)
class Session:
    """A browser session bound to a platform identity.

    ``admin_until`` is a monotonic deadline: the administrator unlock expires
    on its own so a forgotten browser tab cannot decrypt indefinitely.
    """

    token: str
    principal: Principal
    created_at: float
    admin_until: float | None = None
    # Monotonic last-use marker: platform sessions expire after the idle
    # window without a request, not a fixed lifetime from login.
    last_seen: float = 0.0

    def is_admin_unlocked(self, now: float | None = None) -> bool:
        if self.admin_until is None:
            return False
        return (now if now is not None else time.time()) < self.admin_until

    def admin_seconds_remaining(self) -> int | None:
        """Seconds left on the administrator unlock, rounded up; ``None``
        when the session is not unlocked."""
        if not self.is_admin_unlocked():
            return None
        return max(int((self.admin_until - time.time()) // 1) + 1, 1)


def _downgrade(session: Session) -> Session:
    """The same browser session back at the ``user`` role.

    Everything about *who* the caller is must survive the downgrade — notably
    ``ephemeral``. Rebuilding the principal from just the username used to
    erase that marker, which let the local test account step up to
    administrator right after an (always allowed) ``/v1/admin/logout``.
    """
    return Session(
        token=session.token,
        principal=Principal(
            username=session.principal.username,
            role=ROLE_USER,
            ephemeral=session.principal.ephemeral,
        ),
        created_at=session.created_at,
        last_seen=session.last_seen,
    )


# Session lifetimes, in seconds.
_ADMIN_UNLOCK_SECONDS = 30 * 60
_ADMIN_COOLDOWN_SECONDS = 600
_IDLE_SECONDS = 8 * 3600
_TEST_SESSION_SECONDS = 3600


class SessionStore:
    """In-memory session table.

    Sessions are intentionally ephemeral: a restart signs everyone out, which
    is the safe default for a console that can decrypt conversations. The
    authoritative record of who did what lives in the hash-chained audit log,
    not here.
    """

    def __init__(
        self,
        *,
        admin_unlock_seconds: int = _ADMIN_UNLOCK_SECONDS,
        admin_cooldown_seconds: int = _ADMIN_COOLDOWN_SECONDS,
        idle_seconds: int = _IDLE_SECONDS,
        test_session_seconds: int = _TEST_SESSION_SECONDS,
    ) -> None:
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()
        self._admin_unlock_seconds = admin_unlock_seconds
        self._admin_cooldown_seconds = admin_cooldown_seconds
        self._idle_seconds = idle_seconds
        self._test_session_seconds = test_session_seconds
        # username -> monotonic instant when the administrator unlock ended.
        # Drives the cooldown that prevents immediate re-arming.
        self._admin_ended_at: dict[str, float] = {}

    @property
    def admin_unlock_seconds(self) -> int:
        return self._admin_unlock_seconds

    @property
    def admin_cooldown_seconds(self) -> int:
        return self._admin_cooldown_seconds

    @property
    def test_session_seconds(self) -> int:
        return self._test_session_seconds

    def create(self, principal: Principal) -> Session:
        token = secrets.token_urlsafe(32)
        now = time.time()
        session = Session(
            token=token, principal=principal, created_at=now, last_seen=now
        )
        with self._lock:
            self._sessions[token] = session
        return session

    def get(self, token: str | None) -> Session | None:
        """Return the session, expiring its administrator unlock when due.

        The unlock is checked on every access, so the window closes even
        if the browser never sends another request. When it closes the end time
        is remembered so the cooldown can start counting.
        """
        if not token:
            return None
        now = time.time()
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if self._is_expired(session):
                del self._sessions[token]
                return None

            # Refresh the idle marker on use: platform sessions measure
            # inactivity from the last request, not from login.
            session = replace(session, last_seen=now)
            self._sessions[token] = session

            if session.admin_until is not None and now >= session.admin_until:
                # Unlock just expired: fall back to an ordinary user and start
                # the cooldown for this account.
                self._admin_ended_at[session.principal.username] = now
                downgraded = _downgrade(session)
                self._sessions[token] = downgraded
                return downgraded
            return session

    def _is_expired(self, session: Session) -> bool:
        """Lifetime check.

        The local test account lives exactly one hour from login; platform
        sessions expire after the idle window measured from the last request
        (``last_seen`` is refreshed on every access). A restart clears
        everything regardless.
        """
        if session.principal.ephemeral:
            return time.time() - session.created_at > self._test_session_seconds
        reference = session.last_seen or session.created_at
        return time.time() - reference > self._idle_seconds

    def admin_cooldown_remaining(self, username: str) -> int:
        """Seconds this account must still wait before it may unlock again."""
        with self._lock:
            return self._cooldown_remaining_locked(username)

    def _cooldown_remaining_locked(self, username: str) -> int:
        """Cooldown check that assumes the lock is already held.

        Calling the public helper here would deadlock: ``threading.Lock`` is not
        reentrant, so the same thread cannot acquire it twice.
        """
        ended = self._admin_ended_at.get(username)
        if ended is None:
            return 0
        remaining = int(self._admin_cooldown_seconds - (time.time() - ended))
        return max(remaining, 0)

    def grant_admin(self, token: str) -> Session | None:
        """Arm the administrator unlock, or return None when it cannot be armed.

        Returns None when the account is cooling down *or* when the session
        belongs to the local test account. Callers must treat None as "the
        login did not happen" and say why.
        """
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if session.principal.ephemeral:
                # The test account exists to confirm the console renders; it is
                # never allowed to reach the decryption path.
                return None
            if self._cooldown_remaining_locked(session.principal.username) > 0:
                # Locked out: leave the session as an ordinary user.
                return None

            self._admin_ended_at.pop(session.principal.username, None)
            upgraded = Session(
                token=session.token,
                principal=Principal(
                    username=session.principal.username,
                    role=ROLE_ADMIN,
                    via_admin_login=True,
                ),
                created_at=session.created_at,
                last_seen=session.last_seen or time.time(),
                admin_until=time.time() + self._admin_unlock_seconds,
            )
            self._sessions[token] = upgraded
            return upgraded

    def revoke_admin(self, token: str) -> bool:
        """Drop the administrator role immediately and start the cooldown.

        Returns ``False`` when the session was not an administrator session,
        so the caller can skip the cooldown and the audit record (logout is
        then a no-op rather than a privileged event).
        """
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return False
            was_admin = session.principal.is_admin
            if was_admin:
                self._admin_ended_at[session.principal.username] = time.time()
            self._sessions[token] = _downgrade(session)
            return was_admin

    def drop(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()


# ---------------------------------------------------------------------------
# Login brute-force throttle
# ---------------------------------------------------------------------------


def login_token_key(token: str) -> str:
    """Stable, non-reversible throttle key for a presented token.

    The raw token is a secret: the failure counter only needs a stable
    identity, so it uses the first 16 hex chars of the token's SHA-256 and
    the plaintext is never retained in the throttle's memory.
    """
    return "token:" + hashlib.sha256((token or "").encode("utf-8")).hexdigest()[:16]


class LoginThrottle:
    """Brute-force guard shared by every login path.

    Counts consecutive failures per key (a username, the administrator
    username, or a token fingerprint from :func:`login_token_key`). After
    ``max_failures`` consecutive failures the key is frozen for
    ``lockout_seconds``; during the freeze even correct credentials are
    refused — that is the point. A successful login clears the count, and
    once the freeze lapses the count restarts from zero.

    Thread-safe (same ``threading.Lock`` pattern as ``SessionStore``).
    The clock is injectable so tests can step through a lockout without
    sleeping.
    """

    def __init__(
        self,
        *,
        max_failures: int = 3,
        lockout_seconds: float = 300.0,
        clock=time.monotonic,
    ) -> None:
        self._max_failures = max_failures
        self._lockout_seconds = lockout_seconds
        self._clock = clock
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    @property
    def max_failures(self) -> int:
        return self._max_failures

    @property
    def lockout_seconds(self) -> float:
        return self._lockout_seconds

    def locked_for(self, key: str) -> int:
        """Seconds the key is still frozen for; 0 when it is not frozen.

        Call this BEFORE comparing credentials: a locked key must not become
        a timing oracle, and there is no point burning a password check on an
        attempt that will be refused anyway.
        """
        now = self._clock()
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return 0
            # Round up so a 299.5 s wait is reported as 300 s (the caller
            # shows "请 N 秒后重试", and under-promising would be wrong);
            # ceil also maps a just-lapsed freeze to exactly 0.
            remaining = math.ceil(until - now)
            if remaining <= 0:
                # The freeze has lapsed: start over with a clean count.
                self._locked_until.pop(key, None)
                self._failures.pop(key, None)
                return 0
            return remaining

    def record_failure(self, key: str) -> int:
        """Count one failed attempt.

        Returns the lockout duration in seconds when THIS failure triggers
        the freeze (so the caller can tell the user), 0 otherwise.
        """
        now = self._clock()
        with self._lock:
            until = self._locked_until.get(key)
            if until is not None and until > now:
                # Already frozen: the attempt was refused upstream; do not
                # extend the freeze (that would let an attacker grow it).
                return 0
            self._locked_until.pop(key, None)
            count = self._failures.get(key, 0) + 1
            if count >= self._max_failures:
                self._failures.pop(key, None)
                self._locked_until[key] = now + self._lockout_seconds
                return int(self._lockout_seconds)
            self._failures[key] = count
            return 0

    def record_success(self, key: str) -> None:
        """A successful login resets the failure count for this key."""
        with self._lock:
            self._failures.pop(key, None)


# ---------------------------------------------------------------------------
# Platform-side identity resolution (what OpenAgent vouches for)
# ---------------------------------------------------------------------------


class IntrospectionClient(Protocol):
    """Minimal HTTP surface (httpx.Client compatible) for testing."""

    def get(self, url: str, headers: dict) -> object: ...


def _platform_username(body: object) -> str | None:
    """Extract a display name from a platform identity response.

    OpenAgent's ``/api/v1/agent/me`` answers
    ``{userId, username, email, tenantId, roles, ...}``; older or
    hand-written introspection endpoints often return just ``{username}``.
    Prefer the human-readable name, fall back to the stable id, and never
    accept a blank value.
    """
    if not isinstance(body, dict):
        return None
    for key in ("username", "userName", "name", "userId", "user_id", "sub", "email"):
        value = body.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


class IdentityResolver:
    """Resolves an incoming credential into an audit ``user`` identity.

    Sources, in order:

    1. **The local test account** (``AUDIT_TEST_USERNAME``/``AUDIT_TEST_PASSWORD``).
       A deliberate fallback for when the platform is not forwarding an
       identity — enough to confirm the console renders, never enough to
       decrypt. It cannot step up to administrator.
    2. **Static password accounts** (``AUDIT_STATIC_USERS``): ordinary
       non-ephemeral users for local runs, validated by
       :meth:`resolve_password_account` (the test account wins on a name
       collision).
    3. **The OpenAgent platform** (``auth_provider=http``): the incoming bearer
       token is presented to the platform's ``/me`` endpoint, which answers
       who the caller is. That is the normal path.
    4. **``AUDIT_USERS``** (``auth_provider=static``), for local runs where no
       platform is available.

    Every platform identity becomes ``user``. There is no role mapping: the
    administrator capability is granted only by the step-up login, never
    carried by a token's claims.
    """

    def __init__(self, settings: Settings, client: IntrospectionClient | None = None) -> None:
        self._settings = settings
        self._client = client
        self._by_token = {u.token: u for u in settings.users}
        self._static_users = tuple(settings.static_users)
        # token -> (expires_at, username); username=None marks a cached
        # negative lookup so bogus tokens do not hammer the platform.
        self._cache: dict[str, tuple[float, str | None]] = {}
        self._own_client = None
        self._lock = threading.Lock()

    def resolve(self, token: str | None) -> Principal | None:
        if not token:
            return None
        if self._settings.auth_provider == "static":
            entry: UserEntry | None = self._by_token.get(token)
            if entry is None:
                return None
            return Principal(username=entry.username, role=ROLE_USER)
        return self._resolve_platform(token)

    def resolve_test_account(self, username: str, password: str) -> Principal | None:
        """Validate the local test credentials in constant time.

        Returns an ``ephemeral`` principal, which the session store refuses to
        promote to administrator and which expires after one hour.
        """
        expected_user = self._settings.test_username
        expected_password = self._settings.test_password
        if not expected_user or not expected_password:
            # Test login is closed unless explicitly configured on both sides.
            return None

        # An ephemeral account is pointless if it collides with the real admin
        # name, so treat that misconfiguration as "no test account".
        if expected_user == self._settings.admin_username:
            return None

        # ``compare_digest`` only accepts ASCII str; compare the bytes so a
        # Chinese username (or any non-ASCII input) is simply a wrong login
        # instead of a TypeError -> 500.
        user_ok = hmac.compare_digest((username or "").encode(), expected_user.encode())
        password_ok = hmac.compare_digest((password or "").encode(), expected_password.encode())
        if not (user_ok and password_ok):
            return None
        return Principal(username=expected_user, role=ROLE_USER, ephemeral=True)

    def resolve_static_user(self, username: str, password: str) -> Principal | None:
        """Validate an ``AUDIT_STATIC_USERS`` account in constant time.

        Returns a normal (non-ephemeral) ``user`` principal — the same identity
        shape as a static token user, so the session lives the ordinary idle
        window and may step up to administrator. A failed login returns None
        with no observable difference between "no such user" and "wrong
        password": every configured entry is compared on every attempt, so the
        response time depends only on how many accounts exist, never on which
        (if any) matched.
        """
        entries = self._static_users
        if not entries:
            # No static accounts configured: nothing to compare against. The
            # set of configured account names is not a secret.
            return None

        # ``compare_digest`` only accepts ASCII str; compare the bytes so a
        # non-ASCII username is simply a wrong login, not a TypeError -> 500.
        matched: Principal | None = None
        for entry in entries:
            user_ok = hmac.compare_digest((username or "").encode(), entry.username.encode())
            password_ok = hmac.compare_digest((password or "").encode(), entry.password.encode())
            if user_ok and password_ok:
                # Config parsing rejects duplicate usernames, so at most one
                # entry can match; keep looping anyway so the timing stays
                # uniform regardless of where the match sits.
                matched = Principal(username=entry.username, role=ROLE_USER)
        return matched

    def resolve_password_account(self, username: str, password: str) -> Principal | None:
        """The single username/password path shared by every login endpoint.

        Both the local test account and the static ``AUDIT_STATIC_USERS``
        accounts are accepted. When a username is configured as BOTH, the
        test account wins: it predates static users, so existing deployments
        that document a test account keep its ephemeral one-hour behaviour
        (backwards compatibility). The principal's ``ephemeral`` flag tells
        the caller which source matched.
        """
        principal = self.resolve_test_account(username, password)
        if principal is not None:
            return principal
        return self.resolve_static_user(username, password)

    def _resolve_platform(self, token: str) -> Principal | None:
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(token)
            if cached is not None and cached[0] > now:
                if cached[1] is None:
                    return None
                return Principal(username=cached[1], role=ROLE_USER)

        try:
            response = self._http_get(token)
        except Exception:
            return self._reject_platform_token(token)

        if getattr(response, "status_code", 0) != 200:
            # Negative caching: otherwise every unauthenticated request with
            # a bogus bearer token triggers a fresh upstream call (a cheap
            # DoS amplifier on the login endpoints).
            return self._reject_platform_token(token)
        try:
            body = response.json()
        except Exception:
            return self._reject_platform_token(token)

        username = _platform_username(body)
        if not username:
            return self._reject_platform_token(token)

        ttl = float(self._settings.auth_cache_seconds)
        self._remember(token, username, ttl)
        return Principal(username=username, role=ROLE_USER)

    def _reject_platform_token(self, token: str) -> None:
        """Remember a failed platform lookup so bogus tokens hit the cache."""
        self._remember(token, None, _NEGATIVE_CACHE_SECONDS)

    def _remember(self, token: str, username: str | None, ttl: float) -> None:
        with self._lock:
            self._cache[token] = (time.monotonic() + ttl, username)

    def _http_get(self, token: str):
        if self._client is not None:
            return self._client.get(
                self._settings.auth_introspect_url,
                headers={"Authorization": f"Bearer {token}"},
            )

        # One pooled client per resolver instead of a fresh connection per
        # token; created lazily so the static provider never opens one.
        if self._own_client is None:
            self._own_client = httpx.Client(
                timeout=5.0, **httpx_tls_kwargs(self._settings)
            )
        return self._own_client.get(
            self._settings.auth_introspect_url,
            headers={"Authorization": f"Bearer {token}"},
        )
