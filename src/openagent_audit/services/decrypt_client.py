"""Decryption clients used by audit-api.

``HttpDecryptService`` calls the separately deployed decrypt-svc (the only
component holding the private key). ``InProcessDecryptService`` is the
dev/test variant running the same logic in one process.

Both take the administrator's identity with every call: the decrypt service
records who caused the decryption, so the audit trail is complete even when
the two components' logs are reviewed separately.
"""

from __future__ import annotations

import base64
from typing import Protocol

import httpx


class UpstreamDecryptError(Exception):
    """decrypt-svc refused a request and explained why.

    Carries the service's own ``detail`` so the console can tell a key
    rotation problem from data corruption instead of showing one blanket
    "tampered or wrong key" message.
    """

    def __init__(self, detail: str, status_code: int) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


def _upstream_detail(resp: httpx.Response) -> str:
    """Extract the human-readable ``detail`` from a decrypt-svc error."""
    try:
        body = resp.json()
    except ValueError:
        return "解密服务返回了无法解析的错误。"
    detail = body.get("detail") if isinstance(body, dict) else None
    return detail if isinstance(detail, str) and detail else "解密服务拒绝了该请求。"


def _decrypt_failure_detail(exc: Exception) -> str:
    """Name the cause of a failed ``cipher.open`` from its exception message.

    ``RsaEnvelopeCipher.open`` reports *why* it failed: a DEK that cannot be
    unwrapped means the payload was sealed for a different key pair (rotation
    without keeping the retired private key as
    ``AUDIT_RETIRED_PRIVATE_KEY_PATHS``), whereas an AES-GCM authentication
    failure means the DEK opened but the ciphertext or its AAD does not match
    (damaged object, or written under a different object key). Collapsing both
    into one message left operators unable to tell a rotation problem from
    data corruption.
    """
    message = str(exc)
    if "wrong key" in message or "unwrap" in message.lower():
        return (
            "解密失败：该数据是用另一把密钥加密的（密钥已轮换，但旧私钥未配置为 "
            "AUDIT_RETIRED_PRIVATE_KEY_PATHS）。"
        )
    return "解密失败：密文校验不通过（对象损坏或与加密时的标识不一致）。"


class DecryptGateway(Protocol):
    """Decrypt one entity or attachment on behalf of an administrator."""

    def decrypt_entity(self, entity_id: str, *, actor: str, session_user: str) -> bytes: ...

    def decrypt_media(self, object_key: str, *, actor: str, session_user: str) -> bytes: ...


class HttpDecryptService:
    """Client for the separately deployed decrypt-svc.

    The service holds the private key and records who triggered each
    decryption, so every call carries the administrator's identity.
    """

    def __init__(
        self,
        base_url: str,
        service_token: str,
        client=None,
        timeout: float = 10.0,
        tls: dict | None = None,
    ) -> None:
        self._auth_headers = {"Authorization": f"Bearer {service_token}"}
        if client is not None:
            self._client = client
        else:
            # trust_env=False (also carried by the shared tls policy): httpx's
            # trust_env reads the Windows registry / system proxy as well,
            # which on a proxied workstation silently reroutes the internal
            # decrypt call through the proxy (observed: 502 with an empty
            # body, loopback upstream refused).
            kwargs = dict(tls or {})
            kwargs.setdefault("trust_env", False)
            self._client = httpx.Client(
                base_url=base_url.rstrip("/"),
                headers=self._auth_headers,
                timeout=timeout,
                **kwargs,
            )

    def decrypt_entity(self, entity_id: str, *, actor: str, session_user: str) -> bytes:
        resp = self._client.post(
            "/v1/decrypt",
            json={"entity_id": entity_id, "actor": actor, "session_user": session_user},
            headers=self._auth_headers,
        )
        if resp.status_code >= 400:
            raise UpstreamDecryptError(_upstream_detail(resp), resp.status_code)
        return base64.b64decode(resp.json()["plaintext_b64"])

    def decrypt_media(self, object_key: str, *, actor: str, session_user: str) -> bytes:
        resp = self._client.post(
            "/v1/decrypt-media",
            json={"object_key": object_key, "actor": actor, "session_user": session_user},
            headers=self._auth_headers,
        )
        if resp.status_code >= 400:
            raise UpstreamDecryptError(_upstream_detail(resp), resp.status_code)
        return resp.content

    @property
    def bypasses_host_proxy(self) -> bool:
        """Contract check: the internal decrypt call must not honour host
        proxy configuration (see the note in ``__init__``)."""
        return getattr(self._client, "trust_env", False) is False


class InProcessDecryptService:
    """Dev/test variant: decrypts directly from the vault in this process."""

    def __init__(self, *, cipher, vault, object_store=None, audit=None) -> None:
        self._cipher = cipher
        self._vault = vault
        self._store = object_store
        self._audit = audit

    def _record_decrypt(
        self,
        *,
        actor: str,
        session_user: str,
        action: str,
        object_type: str,
        object_id: str,
        detail: dict | None = None,
    ) -> None:
        """Append the service-side audit record when an audit log is wired."""
        if self._audit is None:
            return
        payload = {"session_user": session_user or actor}
        payload.update(detail or {})
        self._audit.append(
            actor=actor,
            role="admin",
            action=action,
            object_type=object_type,
            object_id=object_id,
            detail=payload,
        )

    def decrypt_entity(self, entity_id: str, *, actor: str, session_user: str) -> bytes:
        row = self._vault.get_entity(entity_id)
        if row is None:
            raise KeyError(entity_id)
        plaintext = self._cipher.open(row.ciphertext, aad=entity_id.encode("ascii"))
        self._record_decrypt(
            actor=actor,
            session_user=session_user,
            action="DECRYPT_PERFORMED",
            object_type="entity",
            object_id=entity_id,
            detail={"entity_type": row.entity_type},
        )
        return plaintext

    def decrypt_media(self, object_key: str, *, actor: str, session_user: str) -> bytes:
        if self._store is None:
            raise RuntimeError("object store is not configured")
        sealed = self._store.get(object_key)
        # Media is stored encrypted with AAD = object key (same as decrypt-svc).
        try:
            plaintext = self._cipher.open(
                sealed.decode("ascii") if isinstance(sealed, bytes) else sealed,
                aad=object_key.encode("utf-8"),
            )
        except Exception as exc:
            detail = _decrypt_failure_detail(exc)
            # 与 decrypt-svc 一致：失败也必须留痕，否则单进程部署下解密失败无从追查。
            self._record_decrypt(
                actor=actor,
                session_user=session_user,
                action="DECRYPT_FAILED",
                object_type="media",
                object_id=object_key,
                detail={"reason": "wrong_key" if "另一把密钥" in detail else "tampered"},
            )
            raise UpstreamDecryptError(detail, 422) from exc
        self._record_decrypt(
            actor=actor,
            session_user=session_user,
            action="MEDIA_DECRYPT_PERFORMED",
            object_type="media",
            object_id=object_key,
        )
        return plaintext
