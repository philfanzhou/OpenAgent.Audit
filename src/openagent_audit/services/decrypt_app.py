"""decrypt-svc entry point: ``uvicorn openagent_audit.services.decrypt_app:app``.

Runs as its own deployment (proposal §08 ③): the only service holding the
private key / ``kms:Decrypt``, independently auditing every decryption. The
app is built lazily so importing the module never touches key material.
"""

from __future__ import annotations

from openagent_audit.services.decrypt_svc import create_app


def __getattr__(name: str):
    if name == "app":
        return create_app()
    raise AttributeError(name)
