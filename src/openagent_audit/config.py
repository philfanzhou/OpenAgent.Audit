"""Application settings, resolved from environment variables.

Everything that the proposal marks as “待合规确认” (mask depth, retention, reveal
TTL) is a configuration knob here with a conservative default — the code never
hard-codes a compliance decision.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

# The audit plane has exactly two roles: ordinary staff (masked data only) and
# an administrator who can reveal originals after a step-up login.
ROLES = ("user", "admin")

# Masking Gateway defaults (overridable via AUDIT_GATEWAY_* env vars).
DEFAULT_CONTENT_PREFIXES = (
    "gen_ai.", "langfuse.observation", "llm.", "prompt", "completion",
    "content", "message", "input", "output",
)
DEFAULT_SESSION_ATTRS = (
    "langfuse.session.id", "session.id", "conversation.id",
    "openagent.conversation_id", "conversation_id",
)
DEFAULT_USER_ATTRS = (
    "openagent.username",
    "langfuse.user.id", "user.id", "enduser.id",
    "openagent.user_id", "user_id",
)
DEFAULT_AGENT_ATTRS = (
    "agent.id", "openagent.agent_id", "agent_id", "gen_ai.agent",
)

# Maximum accepted OTLP export body size (16 MiB) used when the
# environment variable is not set.
_DEFAULT_MAX_BODY_BYTES = 16 * 1024 * 1024

# Defaults shared by the Settings dataclass fields and their from_env fallbacks.
_DEFAULT_AUDIT_DB_URL = "sqlite:///./data/audit.db"
_DEFAULT_SERVICE_TOKEN = "dev-service-token"
_DEFAULT_DISPLAY_TIMEZONE = "Asia/Shanghai"


@dataclass(frozen=True)
class StaticUserEntry:
    """One local username/password account: username+password -> ``user``.

    Unlike the ephemeral test account, a static user is a real platform-side
    identity: non-ephemeral (so it may step up to admin) with a normal session
    lifetime, exactly like a token user from ``AUDIT_USERS``.
    """

    username: str
    password: str
    role: str

    def validate(self) -> None:
        if self.role not in ROLES:
            raise ValueError(f"unknown role {self.role!r}; expected one of {ROLES}")
        # Same reasoning as UserEntry: a declared password identity is always
        # an ordinary user; the admin role only comes from the step-up login.
        if self.role != "user":
            raise ValueError(
                f"AUDIT_STATIC_USERS entry for {self.username!r} declares role {self.role!r}; "
                "password identities are always 'user'. The administrator role is "
                "granted by the admin login, not by a static account."
            )
        if not self.username or not self.password:
            raise ValueError("AUDIT_STATIC_USERS entries need a non-empty username and password")

    def __repr__(self) -> str:
        # The password authenticates the user; never render it.
        return f"StaticUserEntry(username={self.username!r}, role={self.role!r}, password='***')"


def _csv_or_default(raw: str | None, default: tuple[str, ...]) -> tuple[str, ...]:
    if not raw:
        return default
    items = tuple(p.strip() for p in raw.split(",") if p.strip())
    return items or default


@dataclass(frozen=True)
class UserEntry:
    """One audit-plane user: bearer token -> (username, role)."""

    token: str
    username: str
    role: str

    def validate(self) -> None:
        if self.role not in ROLES:
            raise ValueError(f"unknown role {self.role!r}; expected one of {ROLES}")
        # Entries in AUDIT_USERS describe platform identities. They are always
        # ordinary users: the administrator role is granted only by the
        # step-up login, never carried by a token, so declaring it here is a
        # configuration mistake that would quietly hand out decryption.
        if self.role != "user":
            raise ValueError(
                f"AUDIT_USERS entry for {self.username!r} declares role {self.role!r}; "
                "platform identities are always 'user'. The administrator role is "
                "granted by the admin login, not by a token."
            )

    def __repr__(self) -> str:
        # The token authenticates the user; never render it.
        return f"UserEntry(username={self.username!r}, role={self.role!r}, token='***')"


@dataclass(frozen=True)
class Settings:
    env: str = "dev"

    # Audit domain storage. sqlite for dev/tests, postgres for deployment
    # (see deploy/10_audit_schema.sql for the production schema and grants).
    audit_db_url: str = _DEFAULT_AUDIT_DB_URL

    # Shared secret between audit-api and decrypt-svc (bearer token).
    service_token: str = _DEFAULT_SERVICE_TOKEN

    # Audit-plane users: AUDIT_USERS="token:alice:auditor,token2:bob:compliance_lead"
    users: tuple[UserEntry, ...] = ()

    # Static username/password accounts (ordinary users, NOT ephemeral):
    # AUDIT_STATIC_USERS="alice:pw-alice:user,bob:pw-bob:user". Same session
    # model as token users. When a name is configured both here and as the
    # test account, the test account wins (backwards compatibility).
    static_users: tuple[StaticUserEntry, ...] = ()

    # Login brute-force guard (all login paths): after this many consecutive
    # failures the same key (username, admin username or token fingerprint)
    # is frozen for ``login_lockout_seconds``.
    login_max_failures: int = 3
    login_lockout_seconds: int = 300

    # Identity source (reserved for the OpenAgent platform integration):
    # "static" uses AUDIT_USERS above; "http" resolves tokens against the
    # platform's introspection endpoint (docs/openagent-integration.md).
    auth_provider: str = "static"
    auth_introspect_url: str = ""
    auth_cache_seconds: float = 60.0

    # Administrator step-up login. The console is used by ordinary staff; the
    # administrator capability is unlocked by typing these credentials inside a
    # signed-in session. Store a hash (scripts/hash_admin_password.py) so a
    # leaked .env does not hand out decryption capability; a plain password is
    # accepted for local runs and hashed on load.
    admin_username: str = "admin"
    admin_password: str = ""
    admin_password_hash: str = ""
    # How long an unlock lasts before the session drops back to a normal user:
    # 30 minutes. The server closes it on its own; the console additionally
    # shows a countdown, tells the user when it has closed and reloads.
    admin_session_minutes: int = 30

    # Display timezone for the console. Audit entries are always stored in UTC
    # (that is the only unambiguous record), but rendering raw UTC makes a
    # 13:37 Beijing event look like 05:37. This shifts for display and is
    # recorded in each page's footer so a reviewer knows what they are reading.
    display_timezone: str = _DEFAULT_DISPLAY_TIMEZONE

    # Local test account. Deliberately a fallback for when the platform is not
    # forwarding an identity: it proves the console renders, and it can never
    # step up to administrator. Sessions expire after one hour.
    # Leave either value empty to disable the test login entirely.
    test_username: str = ""
    test_password: str = ""
    test_session_minutes: int = 60

    # After the unlock ends (by timeout or explicit logout) the same account
    # must wait this long before it may unlock again: 10 minutes.
    admin_cooldown_minutes: int = 10

    # Enterprise SSO login (OIDC Authorization Code + PKCE). Enabled by
    # supplying authority, client id and client secret; the secret is a
    # deployment secret and must come from the environment, not this file.
    # Disabled entirely when client id or secret is empty, in which case the
    # console falls back to the local test account.
    sso_authority: str = ""
    sso_client_id: str = ""
    sso_client_secret: str = ""
    sso_scopes: str = "openid profile email"
    # Override only when the callback address cannot be derived from the
    # request (for example behind a proxy that rewrites the host).
    sso_redirect_uri: str = ""

    # Key custody: "local" (PEM file held only by decrypt-svc) or "kms" (AWS KMS).
    key_provider: str = "local"
    local_private_key_path: str = ""
    retired_private_key_paths: tuple[str, ...] = ()
    local_private_key_passphrase: str = ""
    aws_region: str = ""
    kms_key_id: str = ""
    # Public key used by Agents to seal payloads (only the public key leaves
    # the KMS/admin boundary — Agents can encrypt, never decrypt).
    public_key_path: str = ""

    # Media object storage: "local" (dev) or "s3" (SeaweedFS / MinIO).
    object_store: str = "local"
    object_store_root: str = "./data/objects"
    media_bucket: str = "agent-media"
    # Dedicated Object-Lock bucket for the audit-log archive (never the media bucket).
    archive_bucket: str = "audit-archive"
    archive_retention_days: int = 3650
    s3_endpoint: str = ""
    s3_access_key: str = ""
    s3_secret_key: str = ""

    # Trace store: "local" (dev/tests, stands in for Langfuse queries) or
    # "langfuse" (proxy the Langfuse public API).
    trace_store: str = "local"
    langfuse_host: str = "http://localhost:3000"
    langfuse_public_key: str = ""
    langfuse_secret_key: str = ""
    # Session-index cache (Langfuse mode). Building the session list means
    # paging through every observation, so the console serves the last built
    # index for ``session_cache_seconds`` without touching Langfuse. An index
    # older than that is still returned immediately while one background
    # refresh runs (page flips never wait for the crawl); only past
    # ``session_cache_max_stale_seconds`` does a request block on a refresh.
    session_cache_seconds: float = 60.0
    session_cache_max_stale_seconds: float = 600.0
    # Refreshes of that index are incremental (only observations newer than
    # the last crawl are fetched). Every ``session_index_full_rebuild_seconds``
    # the index is rebuilt from scratch instead, so trace deletions (retention)
    # and late-arriving rows are reflected within that interval.
    session_index_full_rebuild_seconds: float = 900.0

    # Separate decrypt-svc deployment; empty = in-process decrypt (dev only).
    decrypt_svc_url: str = ""

    # Loki copy for real-time alerting; empty disables the fan-out.
    loki_url: str = ""

    # Outbound TLS trust for every HTTP client this process creates
    # (Langfuse, Loki, decrypt-svc, the optional introspection endpoint).
    # Empty = the system CA bundle. Point this at an internal CA bundle when
    # those targets use certificates the container does not already trust;
    # ``REQUESTS_CA_BUNDLE`` / ``SSL_CERT_FILE`` are honoured as fallbacks, and
    # a deployment can opt out of verification entirely with
    # AUDIT_TLS_VERIFY=false (documented as a last resort).
    ca_bundle_path: str = ""
    tls_verify: bool = True

    # Retention / compliance knobs (proposal §10-11; confirm with compliance).
    trace_retention_days: int = 90
    audit_archive_after_days: int = 30
    reveal_ttl_minutes: int = 60

    # PII detection backend: "rules" (built-in, no external model) or
    # "presidio" (Microsoft Presidio + Chinese spaCy model, proposal §11.3).
    pii_backend: str = "rules"

    # Demo seeding: with AUDIT_TRACE_STORE=local, pre-fill sample masked
    # conversations at startup (local manual testing only — never production).
    demo_seed: bool = False

    # --- Masking Gateway (OTLP ingest for non-Python agents, e.g. OpenAgent .NET)
    # Bearer token required on POST /v1/traces; empty disables auth (dev only).
    gateway_ingest_token: str = ""
    # When true, an empty token is a configuration error rather than "auth
    # disabled" — set this in every real deployment so a missing token can
    # never silently open the gateway to unauthenticated plaintext ingress.
    gateway_require_auth: bool = False
    # Ingest limits: a single OTLP export larger than this is rejected with
    # 413 before it is buffered, and a batch with more spans than the cap is
    # rejected as well. Both bound the work one POST can force on the process
    # that holds the masking and key duties.
    gateway_max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES
    gateway_max_spans: int = 5000
    # Mask string span attributes whose key starts with any of these prefixes.
    gateway_content_prefixes: tuple[str, ...] = DEFAULT_CONTENT_PREFIXES
    # Candidate span-attribute keys to map identifiers from (first hit wins).
    gateway_session_attrs: tuple[str, ...] = DEFAULT_SESSION_ATTRS
    gateway_user_attrs: tuple[str, ...] = DEFAULT_USER_ATTRS
    gateway_agent_attrs: tuple[str, ...] = DEFAULT_AGENT_ATTRS

    # Which agent processes export through this process (used by tooling).
    masking_prefixes: tuple[str, ...] = field(
        default=(
            "langfuse.observation.input",
            "langfuse.observation.output",
            "gen_ai.prompt",
            "gen_ai.completion",
        )
    )

    # ------------------------------------------------------------------
    @staticmethod
    def from_env(env: Mapping[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env
        _env = e.get("AUDIT_ENV", "dev")
        _service_token = e.get("AUDIT_SERVICE_TOKEN", _DEFAULT_SERVICE_TOKEN)
        # decrypt-svc accepts this bearer token for every plaintext release.
        # Outside dev/local an unset or well-known default token must not
        # silently deploy: the whole masking model collapses if anyone can
        # forge the service call.
        if _env not in ("dev", "local") and (
            not _service_token or _service_token == _DEFAULT_SERVICE_TOKEN
        ):
            raise ValueError(
                "AUDIT_ENV 不是 dev/local 时必须显式设置 AUDIT_SERVICE_TOKEN"
                "（openssl rand -hex 32），不能为空或使用开发默认值。"
            )
        return Settings(
            env=_env,
            audit_db_url=e.get("AUDIT_DB_URL", _DEFAULT_AUDIT_DB_URL),
            service_token=_service_token,
            users=_parse_users(e.get("AUDIT_USERS", "")),
            static_users=_parse_static_users(e.get("AUDIT_STATIC_USERS", "")),
            login_max_failures=int(e.get("AUDIT_LOGIN_MAX_FAILURES", "3")),
            login_lockout_seconds=int(e.get("AUDIT_LOGIN_LOCKOUT_SECONDS", "300")),
            auth_provider=e.get("AUDIT_AUTH_PROVIDER", "static"),
            auth_introspect_url=e.get("AUDIT_AUTH_INTROSPECT_URL", ""),
            auth_cache_seconds=float(e.get("AUDIT_AUTH_CACHE_SECONDS", "60")),
            admin_username=e.get("AUDIT_ADMIN_USERNAME", "admin"),
            admin_password=e.get("AUDIT_ADMIN_PASSWORD", ""),
            admin_password_hash=e.get("AUDIT_ADMIN_PASSWORD_HASH", ""),
            admin_session_minutes=int(e.get("AUDIT_ADMIN_SESSION_MINUTES", "30")),
            admin_cooldown_minutes=int(e.get("AUDIT_ADMIN_COOLDOWN_MINUTES", "10")),
            sso_authority=e.get("AUDIT_SSO_AUTHORITY", ""),
            sso_client_id=e.get("AUDIT_SSO_CLIENT_ID", ""),
            sso_client_secret=e.get("AUDIT_SSO_CLIENT_SECRET", ""),
            sso_scopes=e.get("AUDIT_SSO_SCOPES", "openid profile email"),
            sso_redirect_uri=e.get("AUDIT_SSO_REDIRECT_URI", ""),
            test_username=e.get("AUDIT_TEST_USERNAME", ""),
            test_password=e.get("AUDIT_TEST_PASSWORD", ""),
            test_session_minutes=int(e.get("AUDIT_TEST_SESSION_MINUTES", "60")),
            display_timezone=e.get("AUDIT_DISPLAY_TIMEZONE", _DEFAULT_DISPLAY_TIMEZONE),
            key_provider=e.get("AUDIT_KEY_PROVIDER", "local"),
            retired_private_key_paths=_csv_or_default(e.get("AUDIT_RETIRED_PRIVATE_KEY_PATHS"), ()),
            local_private_key_path=e.get("AUDIT_PRIVATE_KEY_PATH", ""),
            local_private_key_passphrase=e.get("AUDIT_PRIVATE_KEY_PASSPHRASE", ""),
            aws_region=e.get("AWS_REGION", ""),
            kms_key_id=e.get("AUDIT_KMS_KEY_ID", ""),
            public_key_path=e.get("AUDIT_PUBLIC_KEY_PATH", ""),
            object_store=e.get("AUDIT_OBJECT_STORE", "local"),
            object_store_root=e.get("AUDIT_OBJECT_STORE_ROOT", "./data/objects"),
            media_bucket=e.get("AUDIT_MEDIA_BUCKET", "agent-media"),
            archive_bucket=e.get("AUDIT_ARCHIVE_BUCKET", "audit-archive"),
            archive_retention_days=int(e.get("AUDIT_ARCHIVE_RETENTION_DAYS", "3650")),
            s3_endpoint=e.get("AUDIT_S3_ENDPOINT", ""),
            s3_access_key=e.get("AUDIT_S3_ACCESS_KEY", ""),
            s3_secret_key=e.get("AUDIT_S3_SECRET_KEY", ""),
            trace_store=e.get("AUDIT_TRACE_STORE", "local"),
            langfuse_host=e.get("LANGFUSE_HOST", "http://localhost:3000"),
            langfuse_public_key=e.get("LANGFUSE_PUBLIC_KEY", ""),
            langfuse_secret_key=e.get("LANGFUSE_SECRET_KEY", ""),
            session_cache_seconds=float(e.get("AUDIT_SESSION_CACHE_SECONDS", "60")),
            session_cache_max_stale_seconds=float(
                e.get("AUDIT_SESSION_CACHE_MAX_STALE_SECONDS", "600")
            ),
            session_index_full_rebuild_seconds=float(
                e.get("AUDIT_SESSION_INDEX_FULL_REBUILD_SECONDS", "900")
            ),
            decrypt_svc_url=e.get("AUDIT_DECRYPT_SVC_URL", ""),
            loki_url=e.get("LOKI_URL", ""),
            ca_bundle_path=_first_non_empty(
                e.get("AUDIT_CA_BUNDLE"),
                e.get("REQUESTS_CA_BUNDLE"),
                e.get("SSL_CERT_FILE"),
            ),
            tls_verify=e.get("AUDIT_TLS_VERIFY", "true").strip().lower()
            not in ("0", "false", "no", "off"),
            trace_retention_days=int(e.get("AUDIT_TRACE_RETENTION_DAYS", "90")),
            audit_archive_after_days=int(e.get("AUDIT_ARCHIVE_AFTER_DAYS", "30")),
            reveal_ttl_minutes=int(e.get("AUDIT_REVEAL_TTL_MINUTES", "60")),
            pii_backend=e.get("AUDIT_PII_BACKEND", "rules"),
            demo_seed=e.get("AUDIT_DEMO_SEED", "").lower() in ("1", "true", "yes", "on"),
            gateway_ingest_token=e.get("AUDIT_GATEWAY_TOKEN", ""),
            gateway_max_body_bytes=int(e.get("AUDIT_GATEWAY_MAX_BODY_BYTES", str(_DEFAULT_MAX_BODY_BYTES))),
            gateway_max_spans=int(e.get("AUDIT_GATEWAY_MAX_SPANS", "5000")),
            gateway_require_auth=e.get("AUDIT_GATEWAY_REQUIRE_AUTH", "").lower()
            in ("1", "true", "yes", "on"),
            gateway_content_prefixes=_csv_or_default(
                e.get("AUDIT_GATEWAY_CONTENT_PREFIXES"), DEFAULT_CONTENT_PREFIXES),
            gateway_session_attrs=_csv_or_default(
                e.get("AUDIT_GATEWAY_SESSION_ATTRS"), DEFAULT_SESSION_ATTRS),
            gateway_user_attrs=_csv_or_default(
                e.get("AUDIT_GATEWAY_USER_ATTRS"), DEFAULT_USER_ATTRS),
            gateway_agent_attrs=_csv_or_default(
                e.get("AUDIT_GATEWAY_AGENT_ATTRS"), DEFAULT_AGENT_ATTRS),
        )

    def user_for_token(self, token: str) -> UserEntry | None:
        for u in self.users:
            if u.token == token:
                return u
        return None

    def __repr__(self) -> str:
        """Redacted representation.

        ``Settings`` holds the audit DB credentials, the private-key
        passphrase and the gateway bearer token. The dataclass default repr
        would print all of them, and a single ``logger.debug(settings)`` or
        an exception traceback rendering the object would leak every secret
        into logs and crash dumps.
        """
        def secret(value: str) -> str:
            return "***" if value else ""

        return (
            f"Settings(env={self.env!r}, audit_db_url={self._redact_url(self.audit_db_url)!r}, "
            f"service_token={secret(self.service_token)!r}, "
            f"users={len(self.users)} entries, static_users={len(self.static_users)} entries, "
            f"auth_provider={self.auth_provider!r}, "
            f"key_provider={self.key_provider!r}, "
            f"private_key_passphrase={secret(self.local_private_key_passphrase)!r}, "
            f"gateway_ingest_token={secret(self.gateway_ingest_token)!r}, "
            f"trace_store={self.trace_store!r}, pii_backend={self.pii_backend!r})"
        )

    @staticmethod
    def _redact_url(url: str) -> str:
        """Hide the password inside ``scheme://user:password@host/db``."""
        if "://" not in url:
            return url
        scheme, _, rest = url.partition("://")
        if "@" not in rest:
            return url
        credentials, _, host = rest.rpartition("@")
        user, sep, _password = credentials.partition(":")
        return f"{scheme}://{user}{sep}***@{host}" if sep else url

    def __post_init__(self) -> None:
        """Reject compliance knobs outside their safe operating range.

        These values gate how long plaintext stays revealable (``reveal_ttl``)
        and how long evidence is kept (``retention``). A typo such as
        ``AUDIT_REVEAL_TTL_MINUTES=100000`` would silently hold a decryption
        window open for weeks, so it fails at construction instead.
        """
        if not 1 <= self.reveal_ttl_minutes <= 1440:
            raise ValueError(
                f"AUDIT_REVEAL_TTL_MINUTES must be between 1 and 1440, got {self.reveal_ttl_minutes}"
            )
        if not 1 <= self.trace_retention_days <= 3650:
            raise ValueError(
                f"AUDIT_TRACE_RETENTION_DAYS must be between 1 and 3650, got {self.trace_retention_days}"
            )
        if not 1 <= self.login_max_failures <= 1000:
            raise ValueError(
                f"AUDIT_LOGIN_MAX_FAILURES must be between 1 and 1000, got {self.login_max_failures}"
            )
        if not 1 <= self.login_lockout_seconds <= 86400:
            raise ValueError(
                "AUDIT_LOGIN_LOCKOUT_SECONDS must be between 1 and 86400, "
                f"got {self.login_lockout_seconds}"
            )
        if not 1 <= self.audit_archive_after_days <= self.trace_retention_days:
            raise ValueError(
                "AUDIT_ARCHIVE_AFTER_DAYS must be >= 1 and <= AUDIT_TRACE_RETENTION_DAYS "
                f"(got {self.audit_archive_after_days} vs {self.trace_retention_days})"
            )


def _first_non_empty(*values: str | None) -> str:
    for value in values:
        if value and value.strip():
            return value.strip()
    return ""


def _parse_users(raw: str) -> tuple[UserEntry, ...]:
    users: list[UserEntry] = []
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split(":")
        if len(parts) != 3:
            raise ValueError(f"AUDIT_USERS entry {chunk!r} must be token:username:role")
        entry = UserEntry(token=parts[0].strip(), username=parts[1].strip(), role=parts[2].strip())
        entry.validate()
        users.append(entry)
    return tuple(users)


def _parse_static_users(raw: str) -> tuple[StaticUserEntry, ...]:
    """Parse ``AUDIT_STATIC_USERS`` — ``username:password:role``, comma separated.

    A password containing ``:`` or ``,`` cannot be expressed in this format;
    such credentials are simply not supported (documented in .env.example).
    Usernames must be unique so a login resolves to exactly one account.
    """
    users: list[StaticUserEntry] = []
    seen: set[str] = set()
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split(":")
        if len(parts) != 3:
            raise ValueError(f"AUDIT_STATIC_USERS entry {chunk!r} must be username:password:role")
        entry = StaticUserEntry(
            username=parts[0].strip(), password=parts[1].strip(), role=parts[2].strip()
        )
        entry.validate()
        if entry.username in seen:
            raise ValueError(f"AUDIT_STATIC_USERS declares {entry.username!r} more than once")
        seen.add(entry.username)
        users.append(entry)
    return tuple(users)


def sqlite_path_from_url(url: str) -> Path:
    """``sqlite:///./data/audit.db`` -> ``Path("data/audit.db")``."""
    prefix = "sqlite:///"
    if not url.startswith(prefix):
        raise ValueError(f"not a sqlite url: {url!r}")
    path = Path(url[len(prefix) :])
    path.parent.mkdir(parents=True, exist_ok=True)
    return path
