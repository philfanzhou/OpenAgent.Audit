"""audit-api + audit-web — the read side (proposal §08 ② 展示 / §11.4).

Two roles, one console:

``user``
    Anyone the OpenAgent platform vouches for. Opens the console, reads masked
    conversations. No plaintext, no admin capabilities.

``admin``
    Unlocked by typing the administrator credentials *inside* a signed-in
    session (the "管理员登录" button). Then a masked placeholder becomes
    clickable: clicking it decrypts that single value and records the act in
    the append-only audit log before returning the text.

The read side never holds the private key: plaintext exists only in the
decrypt service's response, and every access is logged.
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, unquote

import httpx
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from starlette.middleware.gzip import GZipMiddleware

from openagent_audit.bootstrap import (
    build_cipher,
    build_db,
    build_key_provider,
    build_loki,
    build_object_store,
)
from openagent_audit.config import Settings
from openagent_audit.services.audit_log_service import AuditLogService
from openagent_audit.services.auth import (
    ROLE_ADMIN,
    ROLE_LABELS,
    ROLE_USER,
    VIEW_AUDIT_LOG,
    VIEW_MASKED,
    VIEW_METRICS,
    AuthenticationError,
    AuthorizationError,
    IdentityResolver,
    LoginThrottle,
    Principal,
    Session,
    SessionStore,
    check,
    login_token_key,
    verify_password_hash,
)
from openagent_audit.services.decrypt_client import (
    HttpDecryptService,
    InProcessDecryptService,
)
from openagent_audit.services.reveal_service import RevealError, RevealService
from openagent_audit.services.sso import (
    SsoClient,
    SsoError,
    sign_state_cookie,
    verify_state_cookie,
)
from openagent_audit.timezone_display import resolve_timezone, to_display, zone_label
from openagent_audit.tls import httpx_tls_kwargs, warn_if_verification_disabled
from openagent_audit.tracing.drop_monitor import DropMonitor
from openagent_audit.tracing.trace_store import LangfuseTraceStore, LocalTraceStore

_TEMPLATES_DIR = Path(__file__).parent / "templates"
logger = logging.getLogger(__name__)
_SESSION_COOKIE = "openagent_audit_session"
# Platform token handed to the browser, used to resolve who is signed in.
_IDENTITY_COOKIE = "openagent_audit_identity"
# Signed cookie carrying the OIDC state across the SSO round trip.
_SSO_STATE_COOKIE = "openagent_audit_sso_state"
# Secret for signing that cookie; generated per deployment.
_SSO_STATE_SECRET_ENV = "AUDIT_SSO_STATE_SECRET"
# Attachment mimes that may render inline in the console. The mime arrives
# from the untrusted attachment marker in the trace, so everything else is
# downloaded as a byte stream: active content (HTML/SVG/JS) must never be
# served inline in the console origin with the admin session attached.
_MEDIA_INLINE_MIME_TYPES = frozenset({
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/bmp",
    "application/pdf",
    "text/plain",
    "text/csv",
})

# Timestamp format used for every human-readable timestamp in the console.
_TS_FORMAT = "%Y-%m-%d %H:%M:%S"

# Search-first: unconditional browsing of the session list is allowed only up
# to this many sessions; beyond it the UI demands a search/filter.
BROWSE_THRESHOLD = 200


# Paging policy, identical for sessions and the audit log: ten rows per page,
# at most twenty pages. Beyond ~200 entries the console expects a search rather
# than an unbounded scan — that keeps a page load bounded and, for the audit
# log, avoids crawling the whole chain on every click.
PAGE_SIZE = 10
MAX_PAGES = 20
MAX_VISIBLE = PAGE_SIZE * MAX_PAGES


# ---------------------------------------------------------------------------
# Container
# ---------------------------------------------------------------------------


@dataclass
class AppContainer:
    settings: Settings
    db: object
    audit: AuditLogService
    identities: IdentityResolver
    sessions: SessionStore
    reveal: RevealService
    trace_store: object
    object_store: object | None
    drop_monitor: DropMonitor = field(default_factory=DropMonitor)
    sso: SsoClient | None = None
    # Brute-force guard shared by every login path (test account, static
    # users, token logins and the admin step-up). Defaults match the
    # documented AUDIT_LOGIN_* defaults so hand-built containers stay safe.
    login_throttle: LoginThrottle = field(default_factory=LoginThrottle)
    # Display timezone: entries are stored in UTC and rendered in this zone.
    display_tz: object = field(default_factory=lambda: UTC)
    # Brute-force guard for the password-backed login paths.
    login_throttle: LoginThrottle = field(default_factory=LoginThrottle)


def build_container(settings: Settings) -> AppContainer:
    db = build_db(settings)
    audit = AuditLogService(db, build_loki(settings))
    object_store = build_object_store(settings)

    if settings.decrypt_svc_url:
        decrypt = HttpDecryptService(
            settings.decrypt_svc_url, settings.service_token, tls=httpx_tls_kwargs(settings)
        )
    else:
        key_provider = build_key_provider(settings)
        cipher = build_cipher(settings, key_provider)
        decrypt = InProcessDecryptService(
            cipher=cipher,
            key_provider=key_provider,
            vault=db,
            object_store=object_store,
            audit=audit,
        )

    reveal = RevealService(
        decrypt=decrypt, vault=db, audit=audit, media_bucket=settings.media_bucket
    )

    if settings.trace_store == "langfuse":
        trace_store = LangfuseTraceStore(
            settings.langfuse_host,
            settings.langfuse_public_key,
            settings.langfuse_secret_key,
            tls=httpx_tls_kwargs(settings),
            cache_ttl=settings.session_cache_seconds,
            max_stale=settings.session_cache_max_stale_seconds,
            full_rebuild_seconds=settings.session_index_full_rebuild_seconds,
        )
    else:
        trace_store = LocalTraceStore()
        if settings.demo_seed:
            from openagent_audit.services.demo_seed import seed_demo_data

            seed_demo_data(settings, trace_store, db)

    warn_if_verification_disabled(settings)

    sso_client = SsoClient(settings)

    return AppContainer(
        settings=settings,
        db=db,
        audit=audit,
        identities=IdentityResolver(settings),
        sessions=SessionStore(
            admin_unlock_seconds=settings.admin_session_minutes * 60,
            admin_cooldown_seconds=settings.admin_cooldown_minutes * 60,
            test_session_seconds=settings.test_session_minutes * 60,
        ),
        login_throttle=LoginThrottle(
            max_failures=settings.login_max_failures,
            lockout_seconds=settings.login_lockout_seconds,
        ),
        reveal=reveal,
        trace_store=trace_store,
        object_store=object_store,
        display_tz=resolve_timezone(settings.display_timezone),
        sso=sso_client,
    )


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------


class TestLoginBody(BaseModel):
    username: str = ""
    password: str = ""


class AdminLoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=400)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_https(request: Request) -> bool:
    forwarded = request.headers.get("x-forwarded-proto", "")
    if forwarded:
        proto = forwarded.split(",")[0].strip().lower()
        if proto:
            return proto == "https"
    return request.url.scheme == "https"


def _cookie_security(request: Request) -> dict:
    return {"httponly": True, "samesite": "lax", "secure": _is_https(request)}


def search_sessions(
    container: AppContainer,
    *,
    q: str | None = None,
    from_ts: str | None = None,
    to_ts: str | None = None,
    agent: str | None = None,
    include_demo: bool = False,
) -> tuple[list[dict], int, bool, bool]:
    """Filter sessions for both the JSON API and the console page.

    Returns ``(rows, total, demo_hidden, browse_blocked)``.

    * The demo dataset disappears as soon as a real conversation exists, so a
      seeded environment cannot masquerade as production data.
    * ``browse_blocked`` becomes True when more than ``BROWSE_THRESHOLD`` sessions
      exist and no filter was supplied: the console then asks for a search
      instead of paging through an unbounded list.

    This runs on every page flip, so it must stay off the Langfuse hot path:
    the session index comes from the store's cache, and the demo purge only
    runs when that index actually contains demo rows. (The purge itself needs a
    full, uncached ``list_traces`` scan — doing it unconditionally used to
    re-crawl every observation on each paging click.)
    """
    from openagent_audit.services.demo_seed import is_demo_session, purge_demo_data

    def index() -> list[dict]:
        return (
            container.trace_store.list_sessions()
            if hasattr(container.trace_store, "list_sessions")
            else []
        )

    sessions = index()

    # Once real conversations exist the seeded samples are removed from the
    # store, not merely filtered out: after connecting to OpenAgent the console
    # must show platform data only, with nothing left to mistake for it.
    # Only worth a (second) full scan when the index really holds demo rows;
    # in production it never does, so this costs nothing per request.
    if any(is_demo_session(s.get("session_id", "")) for s in sessions) and any(
        not is_demo_session(s.get("session_id", "")) for s in sessions
    ):
        if purge_demo_data(container.trace_store):
            # Traces were just deleted: drop the (now outdated) cached index so
            # the reload and the next page flip read the purged store.
            invalidate = getattr(container.trace_store, "invalidate_sessions_cache", None)
            if callable(invalidate):
                invalidate()
            sessions = index()

    has_real = any(not is_demo_session(s.get("session_id", "")) for s in sessions)
    demo_hidden = has_real and not include_demo
    if demo_hidden:
        sessions = [s for s in sessions if not is_demo_session(s.get("session_id", ""))]

    def sort_key(session: dict):
        return session.get("last_ts") or session.get("first_ts") or datetime.min.replace(
            tzinfo=UTC
        )

    sessions = sorted(sessions, key=sort_key, reverse=True)

    def in_scope(session: dict) -> bool:
        moment = sort_key(session)
        if from_ts:
            start, _ = display_range_to_utc(from_ts, None, container.display_tz)
            if start and moment < start:
                return False
        if to_ts:
            _, end = display_range_to_utc(None, to_ts, container.display_tz)
            if end and moment >= end:
                return False
        return True

    filtered_any = False
    if from_ts or to_ts:
        sessions = [s for s in sessions if in_scope(s)]
        filtered_any = True
    if agent:
        needle = agent.lower()
        sessions = [s for s in sessions if any(needle in str(t).lower() for t in s.get("agent_tags", []))]
        filtered_any = True
    if q:
        needle = q.lower()
        sessions = [
            s
            for s in sessions
            if needle in str(s.get("session_id", "")).lower()
            or needle in str(s.get("user_id", "")).lower()
            or any(needle in str(t).lower() for t in s.get("agent_tags", []))
        ]
        filtered_any = True

    total = len(sessions)
    browse_blocked = not filtered_any and total > BROWSE_THRESHOLD
    return sessions, total, demo_hidden, browse_blocked


def _cooldown_message(seconds: int) -> str:
    """Human-readable wait time for the administrator login form."""
    minutes, secs = divmod(max(seconds, 0), 60)
    if minutes and secs:
        wait = f"{minutes} 分 {secs} 秒"
    elif minutes:
        wait = f"{minutes} 分钟"
    else:
        wait = f"{secs} 秒"
    return f"该账号刚刚结束管理员会话，需等待 {wait} 后才能再次登录。"


def _lockout_message(seconds: int) -> str:
    """Human-readable wait time for the brute-force login freeze."""
    minutes, secs = divmod(max(seconds, 0), 60)
    if minutes and secs:
        wait = f"{minutes} 分 {secs} 秒"
    elif minutes:
        wait = f"{minutes} 分钟"
    else:
        wait = f"{secs} 秒"
    return f"登录失败次数过多，请 {wait} 后重试。"


def _admin_credentials_match(settings: Settings, username: str, password: str) -> bool:
    """Check the administrator credentials against whichever form is configured.

    A hash (``AUDIT_ADMIN_PASSWORD_HASH``) takes precedence over a plaintext
    password (``AUDIT_ADMIN_PASSWORD``, for local runs). The username is always
    compared in constant time, and an unknown account is still compared so the
    response time does not disclose whether the account exists.
    """
    # ``compare_digest`` only accepts ASCII str: compare bytes so a non-ASCII
    # username cannot raise (it is simply a wrong login).
    username_ok = hmac.compare_digest((username or "").encode(), settings.admin_username.encode())

    if settings.admin_password_hash:
        password_ok = verify_password_hash(settings.admin_password_hash, password or "")
    elif settings.admin_password:
        password_ok = hmac.compare_digest((password or "").encode(), (settings.admin_password or "").encode())
    else:
        # No credential configured: the administrator login is closed rather
        # than open. An empty password must never unlock decryption.
        return False

    return username_ok and password_ok


def display_range_to_utc(
    from_ts: str | None,
    to_ts: str | None,
    tz,
) -> tuple[datetime | None, datetime | None]:
    """Interpret operator-entered times in the display zone, return UTC bounds.

    An operator typing "2026-11-06 09:00" means nine in the morning *their*
    time. Comparing that string directly against stored UTC would silently
    query an eight-hour window in the wrong place, so the naive value is
    attached to the display zone first and then converted.
    """
    def parse(value: str | None) -> datetime | None:
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail="时间格式无效，请使用 YYYY-MM-DD 或 YYYY-MM-DD HH:MM"
            ) from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=tz)
        return parsed.astimezone(UTC)

    return parse(from_ts), parse(to_ts)


def _record_login(container: AppContainer, principal: Principal, detail: dict) -> None:
    """Append the ``LOGIN`` audit entry for a newly created session.

    Three sign-in paths open a session — a platform token, the local test
    account and the SSO round trip. They differ only in the detail they
    record, so the entry shape they share (actor, role, object and the
    ``LOGIN`` action) is built here.
    """
    container.audit.append(
        actor=principal.username,
        role=principal.role,
        action="LOGIN",
        object_type="session",
        object_id=principal.username,
        detail=detail,
    )


def _record_admin_login(container: AppContainer, settings: Settings, session: Session) -> None:
    """Append the ``ADMIN_LOGIN`` audit entry for a successful admin unlock.

    The JSON endpoint and the console form record the same event with the
    same fields, so both call this one builder.
    """
    container.audit.append(
        actor=settings.admin_username,
        role=ROLE_ADMIN,
        action="ADMIN_LOGIN",
        object_type="admin",
        object_id=settings.admin_username,
        detail={
            "session_user": session.principal.username,
            "unlock_minutes": settings.admin_session_minutes,
            "cooldown_minutes": settings.admin_cooldown_minutes,
        },
    )


def _record_admin_login_blocked(
    container: AppContainer, session: Session, object_id: str,
    *, reason: str, retry_after: float,
) -> None:
    """Append an ADMIN_LOGIN_BLOCKED entry for a refused admin step-up.

    Both the JSON endpoint and the console form refuse a login during the
    cooldown or the failure throttle; only the recorded object id differs.
    """
    container.audit.append(
        actor=session.principal.username,
        role=session.principal.role,
        action="ADMIN_LOGIN_BLOCKED",
        object_type="admin",
        object_id=object_id,
        detail={
            "session_user": session.principal.username,
            "retry_after_seconds": retry_after,
            "reason": reason,
        },
    )


def _record_admin_event(
    container: AppContainer, session: Session, action: str, object_id: str,
    *, reason: str | None = None,
) -> None:
    """Append an admin step-up event (failure, refusal, logout) for *session*."""
    detail = {"session_user": session.principal.username}
    if reason is not None:
        detail["reason"] = reason
    container.audit.append(
        actor=session.principal.username,
        role=session.principal.role,
        action=action,
        object_type="admin",
        object_id=object_id,
        detail=detail,
    )


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------


def create_audit_app(container: AppContainer) -> FastAPI:
    app = FastAPI(title="openagent-audit audit-api", docs_url=None, redoc_url=None)
    # The SPA bundle is ~1 MB uncompressed; gzipping it (and JSON replies) cuts
    # what a browser refresh has to download on every cold load by ~80%.
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.mount("/static", StaticFiles(directory=str(_TEMPLATES_DIR.parent / "static")), name="static")
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
    settings = container.settings
    # Entries are stored in UTC; pages render them in this zone and label it.
    display_tz = resolve_timezone(settings.display_timezone)
    display_zone_label = zone_label(display_tz)

    # -- identity ---------------------------------------------------------

    def resolve_principal(request: Request) -> Principal | None:
        """The effective identity for this request.

        A session cookie is authoritative (it carries any admin unlock); the
        identity cookie lets API clients present a platform token directly.
        """
        session = container.sessions.get(request.cookies.get(_SESSION_COOKIE))
        if session is not None:
            return session.principal

        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header[:7].lower() == "bearer " else None
        if token is None:
            stored = request.cookies.get(_IDENTITY_COOKIE)
            # Written percent-encoded (see the login handler); decoding here
            # keeps the raw bytes out of the cookie jar.
            token = unquote(stored) if stored else None
        return container.identities.resolve(token)

    def require(request: Request, permission: str) -> Principal:
        return check(resolve_principal(request), permission)

    def log_view(principal: Principal, action: str, object_type: str, object_id: str) -> None:
        container.audit.append(
            actor=principal.username,
            role=principal.role,
            action=action,
            object_type=object_type,
            object_id=object_id,
        )

    def _audit_login_locked(key: str, waiting: int, reason: str) -> None:
        """Record a login freeze (triggered or hit) in the audit log."""
        container.audit.append(
            actor=key[:200],
            role=ROLE_USER,
            action="LOGIN_LOCKED",
            object_type="login",
            object_id=key[:200],
            detail={"retry_after_seconds": waiting, "reason": reason},
        )

    def _password_login(username: str, password: str) -> tuple[Principal | None, str, str, int]:
        """Username/password sign-in shared by /console/api/login/test and /ui/login.

        Accepts both the local test account and the ``AUDIT_STATIC_USERS``
        accounts (test account first on a name collision — backwards
        compatibility, see ``IdentityResolver.resolve_password_account``).
        Returns ``(principal, via, error, status)``: on failure the principal
        is None and the caller answers with the given status and message.

        The brute-force freeze is checked BEFORE any credential comparison so
        a frozen key cannot be used as a timing oracle, and every attempt is
        counted (or cleared) exactly here — never in the endpoints.
        """
        name = (username or "").strip()
        # 计数维度：用户名（与令牌/管理员路径各自独立）。
        key = name or "<empty-username>"
        waiting = container.login_throttle.locked_for(key)
        if waiting > 0:
            # 冻结期间即使凭据正确也拒绝。
            _audit_login_locked(key, waiting, "locked-out")
            return None, "", _lockout_message(waiting), 429

        principal = container.identities.resolve_password_account(name, password or "")
        if principal is None:
            triggered = container.login_throttle.record_failure(key)
            if triggered:
                _audit_login_locked(key, triggered, "brute-force")
            if name and not (password or ""):
                error = "请输入密码。"
            elif (
                not (settings.test_username and settings.test_password)
                and not settings.static_users
            ):
                error = (
                    "本地账号登录未启用（未配置 AUDIT_TEST_* 或 AUDIT_STATIC_USERS）。"
                    "请改用企业账号登录。"
                )
            else:
                # 不区分“用户不存在”与“密码错误”。
                error = "账号或密码不正确。"
            return None, "", error, 401

        container.login_throttle.record_success(key)
        via = "test-account" if principal.ephemeral else "static-user"
        return principal, via, "", 200

    def page_args(page: int, page_size: int | None = None) -> tuple[int, int]:
        """Clamp paging to the console policy: 10 per page, at most 20 pages.

        ``page_size`` from the caller is accepted for API compatibility but is
        confined to the policy, so a client cannot ask for a 10 000-row page.
        """
        clamped_page = min(max(page, 1), MAX_PAGES)
        clamped_size = min(max(page_size or PAGE_SIZE, 1), PAGE_SIZE)
        return clamped_page, clamped_size

    def paging_meta(total: int, page: int, size: int) -> dict:
        """Paging envelope shared by every list endpoint and page."""
        max_visible = size * MAX_PAGES
        visible = min(total, max_visible)
        total_pages = max(1, (visible + size - 1) // size)
        return {
            "total": total,
            "page": page,
            "page_size": size,
            "total_pages": total_pages,
            "max_pages": MAX_PAGES,
            "max_visible": max_visible,
            # True when older rows exist but are out of reach without a search.
            "truncated": total > max_visible,
        }

    def time_range(from_ts: str | None, to_ts: str | None):
        """Parse ``from_ts``/``to_ts`` query values into aware UTC datetimes.

        A value without an offset is interpreted in the console's *display*
        zone, exactly like ``/v1/sessions`` and the audit log do. Taking it
        as the process-local zone instead put the detail endpoint eight hours
        away from the list in a UTC container.
        """
        def parse(value: str | None, name: str) -> datetime | None:
            if not value:
                return None
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError:
                raise HTTPException(
                    status_code=422, detail=f"{name} 不是合法的 ISO-8601 时间"
                ) from None
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=display_tz)
            return parsed.astimezone(UTC)

        return parse(from_ts, "from_ts"), parse(to_ts, "to_ts")

    def render(request: Request, template: str, **ctx) -> Response:
        ctx.setdefault("principal", resolve_principal(request))
        status_code = ctx.pop("status_code", 200)
        ctx["request"] = request
        ctx["role_labels"] = ROLE_LABELS
        ctx["display_zone_label"] = display_zone_label
        return templates.TemplateResponse(request, template, ctx, status_code=status_code)

    # -- health ------------------------------------------------------------

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True, "service": "audit-api", "env": settings.env}

    # -- identity ----------------------------------------------------------

    @app.get("/v1/me")
    def me(request: Request):
        principal = resolve_principal(request)
        if principal is None:
            raise AuthenticationError("认证失败：请先登录。")
        # Seconds left on an active administrator unlock, so the console can
        # close the window client-side at the same moment the server does.
        session = container.sessions.get(request.cookies.get(_SESSION_COOKIE))
        admin_expires_in = (
            session.admin_seconds_remaining()
            if session is not None and principal.is_admin
            else None
        )
        return {
            "username": principal.username,
            "role": principal.role,
            "is_admin": principal.is_admin,
            "can_step_up_to_admin": principal.can_step_up_to_admin,
            "role_label": ROLE_LABELS.get(principal.role, principal.role),
            "admin_expires_in": admin_expires_in,
            "admin_session_minutes": settings.admin_session_minutes,
        }

    @app.post("/v1/admin/login")
    def admin_login(body: AdminLoginBody, request: Request):
        """Step up to administrator inside the current session.

        The credentials are checked here, not in the browser, and the unlock is
        bound to this session so the audit log can attribute every reveal to
        the person who was signed in.
        """
        session_token = request.cookies.get(_SESSION_COOKIE)
        session = container.sessions.get(session_token)
        if session is None:
            raise AuthenticationError("认证失败：请先进入审计系统，再登录管理员账号。")

        waiting = container.sessions.admin_cooldown_remaining(session.principal.username)
        if waiting > 0:
            _record_admin_login_blocked(
                container, session, settings.admin_username, reason="cooldown", retry_after=waiting
            )
            raise HTTPException(status_code=429, detail=_cooldown_message(waiting))

        # Failure throttle: the cooldown above only arms after a successful
        # admin session, so wrong passwords could otherwise be retried
        # indefinitely on this endpoint.
        akey = f"admin:{session.principal.username}"
        throttled = container.login_throttle.retry_after(akey)
        if throttled > 0:
            _record_admin_login_blocked(
                container, session, settings.admin_username,
                reason="failure_throttle", retry_after=throttled
            )
            raise HTTPException(
                status_code=429,
                detail=f"管理员密码错误次数过多，请 {int(throttled) + 1} 秒后再试。",
            )
        # 管理账号由服务端配置（AUDIT_ADMIN_USERNAME）固定，客户端只需提供密码；
        # 此前前端误传企业账号用户名，导致密码正确也永远校验失败。
        # The server validates the configured administrator account and
        # ignores whatever username the client typed (the SPA sends the
        # signed-in user's name there), so record the account that was
        # actually checked rather than a misleading "attempted" name.
        if not _admin_credentials_match(settings, settings.admin_username, body.password):
            container.login_throttle.record_failure(akey)
            _record_admin_event(container, session, "ADMIN_LOGIN_FAILED", settings.admin_username)
            raise AuthenticationError("管理员账号或密码错误。")

        container.login_throttle.record_success(akey)
        upgraded = container.sessions.grant_admin(session_token)  # type: ignore[arg-type]
        if upgraded is None:
            if session.principal.ephemeral:
                _record_admin_event(
                    container, session, "ADMIN_LOGIN_REFUSED", body.username[:200],
                    reason="test_account",
                )
                raise HTTPException(
                    status_code=403,
                    detail="测试账号不能登录管理员。请使用 OpenAgent 正常登录的用户。",
                )
            waiting = container.sessions.admin_cooldown_remaining(session.principal.username)
            raise HTTPException(status_code=429, detail=_cooldown_message(waiting))

        _record_admin_login(container, settings, session)
        return {
            "username": upgraded.principal.username,
            "role": upgraded.principal.role,
            "is_admin": True,
            "expires_in": container.sessions.admin_unlock_seconds,
            "admin_session_minutes": settings.admin_session_minutes,
        }

    @app.post("/v1/admin/logout")
    def admin_logout(request: Request):
        session_token = request.cookies.get(_SESSION_COOKIE)
        session = container.sessions.get(session_token)
        if session is None:
            raise AuthenticationError("认证失败：请先登录。")
        was_admin = container.sessions.revoke_admin(session_token)  # type: ignore[arg-type]
        if was_admin:
            # Only a real administrator logout is an auditable privileged
            # event; for an ordinary session this endpoint is a no-op.
            _record_admin_event(container, session, "ADMIN_LOGOUT", settings.admin_username)
        return {"role": ROLE_USER}

    # -- reading -----------------------------------------------------------

    @app.get("/v1/sessions")
    def list_sessions(
        request: Request,
        page: int = 1,
        page_size: int = PAGE_SIZE,
        q: str | None = None,
        from_ts: str | None = None,
        to_ts: str | None = None,
        agent: str | None = None,
        include_demo: bool = False,
    ):
        require(request, VIEW_MASKED)
        page, size = page_args(page, page_size)
        rows, total, demo_hidden, browse_blocked = search_sessions(
            container,
            q=q,
            from_ts=from_ts,
            to_ts=to_ts,
            agent=agent,
            include_demo=include_demo,
        )
        page_rows = rows[(page - 1) * size : (page - 1) * size + size]
        for r in page_rows:
            for key in ("last_ts", "first_ts"):
                value = r.get(key)
                if isinstance(value, datetime):
                    r[key] = to_display(value, display_tz).strftime(_TS_FORMAT)
        return {
            "sessions": page_rows,
            **paging_meta(total, page, size),
            "browse_blocked": browse_blocked,
            "browse_threshold": BROWSE_THRESHOLD,
            "demo_hidden": demo_hidden,
            "display_zone_label": display_zone_label,
            # True when the store holds more observations than one crawl reads:
            # the list is then incomplete and the console must say so.
            "index_truncated": bool(
                getattr(container.trace_store, "sessions_index_truncated", False)
            ),
        }

    @app.get("/v1/sessions/{session_id}")
    def get_session(
        session_id: str, request: Request, from_ts: str | None = None, to_ts: str | None = None
    ):
        principal = require(request, VIEW_MASKED)
        start, end = time_range(from_ts, to_ts)
        traces = container.trace_store.list_traces(
            session_id=session_id, from_ts=start, to_ts=end, with_observations=True
        )
        if not traces:
            raise HTTPException(status_code=404, detail="会话不存在")
        log_view(principal, "SESSION_VIEWED", "session", session_id)
        trace_dicts = []
        for t in traces:
            d = _trace_dict(t)
            if t.timestamp is not None:
                d["timestamp"] = to_display(t.timestamp, display_tz).strftime(_TS_FORMAT)
            trace_dicts.append(d)
        return {"session_id": session_id, "traces": trace_dicts}

    @app.get("/v1/traces")
    def list_traces(
        request: Request,
        session_id: str | None = None,
        user_id: str | None = None,
        from_ts: str | None = None,
        to_ts: str | None = None,
    ):
        require(request, VIEW_MASKED)
        start, end = time_range(from_ts, to_ts)
        traces = container.trace_store.list_traces(
            session_id=session_id, user_id=user_id, from_ts=start, to_ts=end
        )
        summaries = []
        for t in traces:
            s = _trace_summary(t)
            if t.timestamp is not None:
                s["timestamp"] = to_display(t.timestamp, display_tz).strftime(_TS_FORMAT)
            summaries.append(s)
        return {"traces": summaries}

    @app.get("/v1/audit-log")
    def audit_log(
        request: Request,
        page: int = 1,
        page_size: int = PAGE_SIZE,
        q: str | None = None,
        from_ts: str | None = None,
        to_ts: str | None = None,
        role: str | None = None,
        action: str | None = None,
        verify: bool = False,
    ):
        """Searchable audit log.

        Timestamps are filtered in the console's display timezone (what the
        operator typed) and converted to UTC for the query, because that is how
        entries are stored. Entries come back with both the UTC value and the
        display value so a caller never has to guess.
        """
        require(request, VIEW_AUDIT_LOG)
        page, size = page_args(page, page_size)
        start, end = display_range_to_utc(from_ts, to_ts, display_tz)

        entries = container.db.list_audit(
            limit=size,
            q=q,
            offset=(page - 1) * size,
            from_ts=start,
            to_ts=end,
            role=role,
            action=action,
        )
        total = container.db.count_audit_entries(
            q=q, from_ts=start, to_ts=end, role=role, action=action
        )
        payload = {
            "entries": [
                {
                    "seq": e.seq,
                    "ts": e.ts.isoformat(),
                    "ts_display": to_display(e.ts, display_tz).strftime(_TS_FORMAT),
                    "actor": e.actor,
                    "role": e.role,
                    "role_label": ROLE_LABELS.get(e.role, e.role),
                    "action": e.action,
                    "object_type": e.object_type,
                    "object_id": e.object_id,
                    "detail": e.detail,
                }
                for e in entries
            ],
            **paging_meta(total, page, size),
            "display_timezone": settings.display_timezone,
            "display_zone_label": display_zone_label,
        }
        if verify:
            payload["verification"] = container.audit.verify()
        return payload

    # -- reveal ------------------------------------------------------------

    @app.post("/v1/reveal/{entity_id}")
    def reveal_entity(entity_id: str, request: Request):
        """Decrypt one masked value. Administrator only; always logged."""
        principal = require(request, "reveal")
        try:
            result = container.reveal.reveal_entity(
                entity_id,
                actor=principal.username,
                role=principal.role,
                session_user=principal.username,
            )
        except RevealError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        container.drop_monitor.record_restore_revealed()
        return {
            "entity_id": result.object_id,
            "entity_type": result.entity_type,
            "plaintext": result.plaintext,
        }

    @app.get("/v1/media")
    def media_view(request: Request, key: str, mime: str = "application/octet-stream"):
        """Decrypt one conversation attachment. Administrator only; every
        view is logged by the decrypt service (MEDIA_DECRYPT_PERFORMED).

        ``mime`` comes from the attachment marker in the trace (the object
        store does not record it) and is echoed back as the content type for
        preview/download; it is validated so a crafted value cannot inject
        response headers.
        """
        principal = require(request, "reveal")
        if not re.fullmatch(r"[A-Za-z0-9/._+-]{1,127}", mime or ""):
            raise HTTPException(status_code=422, detail="附件类型无效。")
        # The mime comes from the untrusted attachment marker in the trace.
        # Only passive content may render inline; anything else (text/html,
        # SVG, …) is downloaded instead so it never executes in the console
        # origin with the admin session cookie.
        inline_mime = mime in _MEDIA_INLINE_MIME_TYPES
        try:
            plaintext = container.reveal.reveal_media(
                key,
                actor=principal.username,
                role=principal.role,
                session_user=principal.username,
            )
        except RevealError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        return Response(
            content=plaintext,
            media_type=mime if inline_mime else "application/octet-stream",
            headers={
                "Content-Disposition": "inline" if inline_mime else "attachment",
                # Never let a browser treat decrypted bytes as active content.
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    @app.get("/internal/metrics")
    def metrics(request: Request):
        require(request, VIEW_METRICS)
        return {
            "drops": container.drop_monitor.snapshot(),
            "inventory": _build_inventory(container),
            "config": {
                "trace_retention_days": settings.trace_retention_days,
                "audit_archive_after_days": settings.audit_archive_after_days,
                "trace_store": settings.trace_store,
                "pii_backend": settings.pii_backend,
                "admin_session_minutes": settings.admin_session_minutes,
            },
        }

    @app.get("/internal/metrics/prometheus")
    def metrics_prometheus(request: Request):
        require(request, VIEW_METRICS)
        snap = container.drop_monitor.snapshot()
        lines = [
            f"# TYPE openagent_audit_{name} gauge\nopenagent_audit_{name} {value}"
            for name, value in snap.items()
            if isinstance(value, (int, float))
        ]
        return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    # -- web UI ------------------------------------------------------------

    # ── Console JSON API（Element Plus 单页控制台）────────────────────
    # 与 /ui/* 页面共用同一套会话 Cookie 与业务逻辑；SPA 只换渲染层。

    @app.get("/console/api/meta")
    def console_meta():
        """SPA 启动信息：SSO 是否可用、入口 URL、显示时区。"""
        return {
            "sso_enabled": bool(container.sso and container.sso.is_enabled()),
            "sso_start_url": "/ui/login/sso/start",
            "sso_callback_hint": "/ui/login/sso/callback",
            "display_zone_label": display_zone_label,
        }

    @app.post("/console/api/login/test")
    async def console_login_test(body: TestLoginBody, request: Request):
        """账号登录（JSON）：与 /ui/login 的本地账号路径共用逻辑。

        路径名保留历史 ``login/test``（前端兼容）；既接受测试账号，也接受
        AUDIT_STATIC_USERS 静态账号（静态账号为普通用户、非 ephemeral）。
        """
        principal, via, error, status = _password_login(body.username, body.password)
        if principal is None:
            raise HTTPException(status_code=status, detail=error)

        session = container.sessions.create(principal)
        _record_login(
            container, principal,
            {"via": via, "ephemeral": principal.ephemeral},
        )
        secure = _cookie_security(request)
        response = JSONResponse({"username": principal.username, "role": principal.role})
        response.set_cookie(_SESSION_COOKIE, session.token, **secure)
        return response

    @app.post("/console/api/logout")
    def console_logout(request: Request):
        """退出平台会话（JSON）。"""
        container.sessions.drop(request.cookies.get(_SESSION_COOKIE))
        response = JSONResponse({"ok": True})
        response.delete_cookie(_SESSION_COOKIE)
        return response

    @app.get("/ui")
    def ui_redirect_root():
        return RedirectResponse("/sessions", status_code=302)

    @app.get("/ui/login", response_class=HTMLResponse)
    def ui_login_redirect():
        return RedirectResponse("/login", status_code=302)

    # Generated once per process. The start route signs the state and the
    # callback verifies it, so a per-call value would make every login fail.
    # Across restarts an in-flight login fails and the user retries - the
    # safe default. AUDIT_SSO_STATE_SECRET makes it survive restarts.
    _state_secret = os.environ.get(_SSO_STATE_SECRET_ENV) or secrets.token_urlsafe(32)

    def _sso_state_secret() -> str:
        return _state_secret

    def _render_sso_error(request: Request, message: str, status_code: int) -> Response:
        """Re-render the login page with an SSO failure banner."""
        return render(
            request,
            "login.html",
            error=message,
            test_username=settings.test_username,
            show_test_login=True,
            status_code=status_code,
        )

    def _render_login_error(request: Request, message: str, status_code: int) -> Response:
        """Re-render the manual login page with an error banner."""
        return render(
            request,
            "login.html",
            error=message,
            test_username=settings.test_username,
            show_test_login=True,
            sso_enabled=bool(container.sso and container.sso.is_enabled()),
            status_code=status_code,
        )

    @app.get("/ui/login/sso/start")
    async def ui_sso_start(request: Request):
        """Begin the SSO round trip: state cookie + 302 to the authorize URL."""
        if container.sso is None or not container.sso.is_enabled():
            return RedirectResponse("/ui/login", status_code=302)

        base_url = str(request.base_url).rstrip("/")
        state_secret = _sso_state_secret()
        try:
            url, state, verifier = await container.sso.authorization_url(base_url)
        except SsoError as exc:
            return _render_sso_error(request, str(exc), 502)

        response = RedirectResponse(url, status_code=302)
        # Signed, short-lived cookies bind the round trip to this browser.
        # The callback verifies the returned state against the signed value,
        # which is the CSRF defence; the verifier completes PKCE.
        response.set_cookie(
            _SSO_STATE_COOKIE,
            sign_state_cookie(state, state_secret),
            max_age=600,
            **_cookie_security(request),
        )
        response.set_cookie(
            "openagent_audit_sso_pkce",
            verifier,
            max_age=600,
            **_cookie_security(request),
        )
        return response

    @app.get("/ui/login/sso/callback")
    async def ui_sso_callback(request: Request):
        """Finish the SSO round trip: verify state, exchange code, sign in."""
        state_cookie = request.cookies.get(_SSO_STATE_COOKIE)
        pkce_verifier = request.cookies.get("openagent_audit_sso_pkce")
        if not state_cookie or not pkce_verifier:
            return _render_sso_error(
                request, "SSO 登录会话缺失，请重新点击「用企业账号登录」。", 400
            )

        query_state = request.query_params.get("state")
        code = request.query_params.get("code")
        if not query_state or not code:
            error = request.query_params.get("error_description") or request.query_params.get("error")
            return _render_sso_error(
                request, f"SSO 登录被取消或失败：{error or '未知原因'}。", 401
            )

        try:
            expected_state = verify_state_cookie(state_cookie, _sso_state_secret())
        except SsoError as exc:
            return _render_sso_error(request, str(exc), 400)

        if not hmac.compare_digest(query_state, expected_state):
            return _render_sso_error(
                request, "SSO 回调校验失败（state 不匹配），请重新登录。", 400
            )

        base_url = str(request.base_url).rstrip("/")
        try:
            identity = await container.sso.exchange_and_identify(
                base_url, code, pkce_verifier)
        except SsoError as exc:
            return _render_sso_error(request, str(exc), 502)

        principal = Principal(username=identity.username, role=ROLE_USER)
        session = container.sessions.create(principal)
        # The SSO's claims go into the login record: the audit console is where
        # "who signed in" is answered, and a bare username like a UUID is exactly
        # the kind of mystery these claims explain.
        _record_login(
            container,
            principal,
            {
                "via": "sso",
                "ephemeral": False,
                "sso_claims": {
                    str(key): str(value)[:200]
                    for key, value in identity.raw_claims.items()
                },
            },
        )
        response = RedirectResponse("/ui/sessions", status_code=302)
        response.set_cookie(_SESSION_COOKIE, session.token, **_cookie_security(request))
        # The SSO round-trip cookies have served their purpose.
        response.delete_cookie(_SSO_STATE_COOKIE, secure=_is_https(request))
        response.delete_cookie("openagent_audit_sso_pkce", secure=_is_https(request))
        return response

    @app.post("/ui/login")
    async def ui_login_post(
        request: Request,
        token: str = Form(""),
        username: str = Form(""),
        password: str = Form(""),
    ):
        """Manual sign-in paths.

        The primary path is the SSO round trip above. This endpoint handles the
        two manual fallbacks: pasting a platform token, and the local
        username/password accounts (the ephemeral test account and the
        ``AUDIT_STATIC_USERS`` static accounts — both via the shared
        ``_password_login`` so the brute-force guard covers them).
        """
        principal: Principal | None = None
        via = ""
        token_value = (token or "").strip()
        token_failed = False

        if token_value:
            # 令牌登录也计入防暴力计数；键为令牌指纹（哈希），不存明文。
            tkey = login_token_key(token_value)
            waiting = container.login_throttle.locked_for(tkey)
            if waiting > 0:
                _audit_login_locked(tkey, waiting, "locked-out")
                return _render_login_error(
                    request,
                    _lockout_message(waiting),
                    429,
                )
            principal = container.identities.resolve(token_value)
            if principal is None:
                token_failed = True
                triggered = container.login_throttle.record_failure(tkey)
                if triggered:
                    _audit_login_locked(tkey, triggered, "brute-force")
            else:
                container.login_throttle.record_success(tkey)
                via = settings.auth_provider

        if principal is None and (username.strip() or password):
            principal, via, error, status = _password_login(username, password)
            if principal is None:
                return render(
                    request,
                    "login.html",
                    error=error,
                    test_username=settings.test_username,
                    show_test_login=True,
                    sso_enabled=bool(container.sso and container.sso.is_enabled()),
                    status_code=status,
                )
        if principal is None:
            if token_failed:
                message = "OpenAgent 令牌无效，或平台暂时不可达。"
            else:
                message = "请使用企业账号登录，或使用本地账号登录。"
            return _render_login_error(request, message, 401)

        session = container.sessions.create(principal)
        _record_login(
            container, principal,
            {"via": via, "ephemeral": principal.ephemeral},
        )
        secure = _cookie_security(request)
        response = RedirectResponse("/ui/sessions", status_code=302)
        response.set_cookie(_SESSION_COOKIE, session.token, **secure)
        if token.strip():
            # Kept so API clients can reuse the same browser session. The
            # form value is percent-encoded before it becomes a cookie value:
            # no raw user bytes (CR/LF, separators) can reach the Set-Cookie
            # line, and the charset is limited on top of that.
            response.set_cookie(
                _IDENTITY_COOKIE,
                quote(token.strip(), safe=""),
                **secure,
            )
        return response

    @app.post("/ui/logout")
    def ui_logout(request: Request):
        container.sessions.drop(request.cookies.get(_SESSION_COOKIE))
        response = RedirectResponse("/ui/login", status_code=302)
        response.delete_cookie(_SESSION_COOKIE, secure=_is_https(request))
        response.delete_cookie(_IDENTITY_COOKIE, secure=_is_https(request))
        return response

    @app.post("/ui/admin/login")
    def ui_admin_login(
        request: Request, username: str = Form(...), password: str = Form(...)
    ):
        """Administrator step-up from the console header."""
        session_token = request.cookies.get(_SESSION_COOKIE)
        session = container.sessions.get(session_token)
        if session is None:
            return RedirectResponse("/ui/login", status_code=302)

        def _render_admin_error(error: str, status_code: int, **extra) -> Response:
            """Re-render the admin step-up form with *error* and *status_code*."""
            return render(
                request,
                "admin_login.html",
                error=error,
                session_user=session.principal.username,
                status_code=status_code,
                **extra,
            )

        # Cooldown is checked before the password so a locked-out account
        # cannot use the form as a credential oracle.
        waiting = container.sessions.admin_cooldown_remaining(session.principal.username)
        if waiting > 0:
            _record_admin_login_blocked(
                container, session, username[:200], reason="cooldown", retry_after=waiting
            )
            return _render_admin_error(
                _cooldown_message(waiting), 429, wait_seconds=waiting
            )

        # Failure throttle keyed on the session user: the cooldown above only
        # arms after a successful admin session, so without this a wrong
        # password could be retried indefinitely.
        akey = f"admin:{session.principal.username}"
        throttled = container.login_throttle.retry_after(akey)
        if throttled > 0:
            _record_admin_login_blocked(
                container, session, username[:200], reason="failure_throttle", retry_after=throttled
            )
            return _render_admin_error(
                f"管理员密码错误次数过多，请 {int(throttled) + 1} 秒后再试。",
                429,
                wait_seconds=throttled,
            )

        if not _admin_credentials_match(settings, username, password):
            container.login_throttle.record_failure(akey)
            _record_admin_event(container, session, "ADMIN_LOGIN_FAILED", username[:200])
            return _render_admin_error("管理员账号或密码错误。", 401)

        container.login_throttle.record_success(akey)
        upgraded = container.sessions.grant_admin(session_token)  # type: ignore[arg-type]
        if upgraded is None:
            if session.principal.ephemeral:
                _record_admin_event(
                    container, session, "ADMIN_LOGIN_REFUSED", username[:200],
                    reason="test_account",
                )
                return _render_admin_error(
                    "测试账号不能登录管理员。请使用 OpenAgent 正常登录的用户。", 403
                )
            # lost a race with another tab; still cooling down
            waiting = container.sessions.admin_cooldown_remaining(session.principal.username)
            return _render_admin_error(
                _cooldown_message(waiting), 429, wait_seconds=waiting
            )

        _record_admin_login(container, settings, session)
        return RedirectResponse("/ui/sessions", status_code=302)

    @app.get("/ui/admin/login", response_class=HTMLResponse)
    def ui_admin_login_redirect():
        return RedirectResponse("/sessions", status_code=302)

    @app.post("/ui/admin/logout")
    def ui_admin_logout(request: Request):
        session_token = request.cookies.get(_SESSION_COOKIE)
        session = container.sessions.get(session_token)
        if session is not None and container.sessions.revoke_admin(session_token):  # type: ignore[arg-type]
            _record_admin_event(container, session, "ADMIN_LOGOUT", settings.admin_username)
        return RedirectResponse("/ui/sessions", status_code=302)

    @app.get("/ui/sessions", response_class=HTMLResponse)
    def ui_sessions_redirect():
        return RedirectResponse("/sessions", status_code=302)

    @app.get("/ui/sessions/{session_id}", response_class=HTMLResponse)
    def ui_session_detail_redirect(session_id: str):
        # The id lands verbatim in the Location header: only plain ids are
        # forwarded so a crafted path segment cannot steer the redirect.
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", session_id):
            return RedirectResponse("/ui/sessions", status_code=302)
        return RedirectResponse(f"/sessions/{session_id}", status_code=302)

    @app.get("/ui/audit-log", response_class=HTMLResponse)
    def ui_audit_log_redirect():
        return RedirectResponse("/audit-log", status_code=302)

        # -- error mapping -----------------------------------------------------

    @app.exception_handler(AuthenticationError)
    def _auth_error(request: Request, exc: AuthenticationError):
        return JSONResponse({"detail": str(exc)}, status_code=401)

    @app.exception_handler(AuthorizationError)
    def _perm_error(request: Request, exc: AuthorizationError):
        return JSONResponse({"detail": str(exc)}, status_code=403)

    @app.exception_handler(httpx.HTTPError)
    def _upstream_error(request: Request, exc: httpx.HTTPError):
        """Langfuse (or another upstream) is unreachable or failing: answer
        503 with a retry hint instead of an unhandled 500."""
        logger.warning("upstream request failed: %s %s", request.method, request.url.path)
        return JSONResponse(
            {"detail": "会话数据源暂时不可用，请稍后重试。", "retry_after": 30},
            status_code=503,
            headers={"Retry-After": "30"},
        )

    # ── SPA（Element Plus 单页控制台）托管 ────────────────────────────
    # 构建产物 frontend/dist 由部署包携带；除保留前缀外的 GET 一律回落
    # 到 index.html，支持客户端路由的深链接。
    spa_dist_candidates = [
        Path(__file__).parents[3] / "frontend" / "dist",
        Path(__file__).parents[2] / "frontend" / "dist",
        Path("/app/frontend/dist"),
    ]
    spa_index = next(
        (c / "index.html" for c in spa_dist_candidates if (c / "index.html").is_file()),
        None,
    )

    @app.get("/{full_path:path}", response_class=FileResponse, include_in_schema=False)
    def spa_fallback(full_path: str):
        reserved = ("api/", "v1/", "ui/", "static/", "console/", "internal/", "healthz")
        if full_path.startswith(reserved):
            raise HTTPException(status_code=404, detail="Not Found")
        if spa_index is None:
            raise HTTPException(status_code=404, detail="Not Found")
        # 真实构建产物（JS/CSS/字体）按原路径返回；仅路由路径回落 index.html。
        # 顺序不能反：把 HTML 当 JS 模块返回会被浏览器拒绝，页面一片空白。
        base = spa_index.parent.resolve()
        # Plain startswith(str(base)) would also pass a sibling directory that
        # merely shares the prefix (dist-evil); is_relative_to pins the check
        # to the dist tree itself, and no traversal segment is accepted.
        if ".." in Path(full_path).parts:
            return FileResponse(spa_index)
        candidate = (base / full_path).resolve()
        if candidate.is_file() and candidate.is_relative_to(base):
            return FileResponse(candidate)
        return FileResponse(spa_index)

    return app


def create_app(settings: Settings | None = None) -> FastAPI:
    """Entry point used by ``uvicorn openagent_audit.services.audit_api:create_app``."""
    return create_audit_app(build_container(settings or Settings.from_env()))


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------


def _trace_summary(t) -> dict:
    return {
        "trace_id": t.trace_id,
        "session_id": t.session_id,
        "user_id": t.user_id,
        "name": t.name,
        "timestamp": str(t.timestamp),
    }


def _build_inventory(container: AppContainer) -> dict:
    inventory: dict = {}
    try:
        inventory["vault_entities"] = container.db.count_entities()
    except Exception:
        inventory["vault_entities"] = None
    try:
        inventory["audit_entries"] = container.db.count_audit_entries()
    except Exception:
        inventory["audit_entries"] = None
    try:
        sessions = (
            container.trace_store.list_sessions()
            if hasattr(container.trace_store, "list_sessions")
            else []
        )
        inventory["sessions"] = len(sessions)
        inventory["traces"] = sum(s.get("trace_count", 0) for s in sessions)
    except Exception:
        inventory["sessions"] = None
        inventory["traces"] = None
    return inventory


def _trace_dict(t) -> dict:
    return {
        "trace_id": t.trace_id,
        "session_id": t.session_id,
        "user_id": t.user_id,
        "agent_tag": t.agent_tag,
        "name": t.name,
        "timestamp": t.timestamp.isoformat(),
        "observations": [
            {
                "id": o.id,
                "type": o.type,
                "name": o.name,
                "input": o.input,
                "output": o.output,
                "model": o.model,
                "usage": o.usage,
                "latency_ms": o.latency_ms,
                "metadata": o.metadata,
            }
            for o in t.observations
        ],
    }
