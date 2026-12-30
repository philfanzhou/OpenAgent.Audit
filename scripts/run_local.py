#!/usr/bin/env python3
"""Start the audit console locally for manual testing.

Boots audit-api (with the server-rendered console) against a throwaway SQLite
database seeded with demo conversations, so the whole two-role flow can be
exercised in a browser without any external service:

    python scripts/run_local.py            # http://127.0.0.1:8100
    python scripts/run_local.py --port 9000

Demo data: every session id starts with ``sess-demo-``. They disappear as soon
as a real conversation exists, which is what the suppression rule is for.

Sign-in tokens are printed at startup.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import secrets
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

DEMO_USERS = "demo-alice:alice:user,demo-bob:bob:user"
ADMIN_USERNAME = "admin"
# Generated per run and printed once at startup. A committed constant would be a
# well-known password that ends up copy-pasted into a real .env.
ADMIN_PASSWORD = secrets.token_urlsafe(12)
TEST_USERNAME = "test"
TEST_PASSWORD = secrets.token_urlsafe(12)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8100)
    parser.add_argument("--data-dir", default=None, help="reuse an existing state directory")
    args = parser.parse_args()

    # Windows consoles default to a legacy code page that cannot render the
    # Chinese banner; force UTF-8 so the startup instructions are readable.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):  # pragma: no cover - non-text streams
        pass

    data_dir = pathlib.Path(args.data_dir) if args.data_dir else pathlib.Path(
        tempfile.mkdtemp(prefix="openagent-audit-local-")
    )
    data_dir.mkdir(parents=True, exist_ok=True)

    # A local key pair, generated once per data directory.
    from openagent_audit.crypto.keys import generate_keypair

    public_key = data_dir / "audit_public_key.pem"
    private_key = data_dir / "audit_private_key.pem"
    # Stable across runs (the key pair is generated once and reused) but not a
    # committed literal: derived from this machine's data directory.
    passphrase = "local-dev:" + hashlib.sha256(str(data_dir).encode()).hexdigest()[:32]
    if not (public_key.exists() and private_key.exists()):
        public, private = generate_keypair(passphrase.encode())
        public_key.write_bytes(public)
        private_key.write_bytes(private)

    # Store the administrator password as a hash, exactly as production should.
    from openagent_audit.services.auth import hash_admin_password

    os.environ.update(
        {
            "AUDIT_DB_URL": f"sqlite:///{data_dir / 'audit.db'}",
            "AUDIT_ENV": "local",
            "AUDIT_USERS": DEMO_USERS,
            "AUDIT_ADMIN_USERNAME": ADMIN_USERNAME,
            "AUDIT_ADMIN_PASSWORD_HASH": hash_admin_password(ADMIN_PASSWORD),
            "AUDIT_ADMIN_SESSION_MINUTES": "5",
            "AUDIT_ADMIN_COOLDOWN_MINUTES": "10",
            "AUDIT_TEST_USERNAME": TEST_USERNAME,
            "AUDIT_TEST_PASSWORD": TEST_PASSWORD,
            "AUDIT_TEST_SESSION_MINUTES": "60",
            "AUDIT_PRIVATE_KEY_PATH": str(private_key),
            "AUDIT_PRIVATE_KEY_PASSPHRASE": passphrase,
            "AUDIT_PUBLIC_KEY_PATH": str(public_key),
            "AUDIT_OBJECT_STORE": "local",
            "AUDIT_OBJECT_STORE_ROOT": str(data_dir / "objects"),
            "AUDIT_TRACE_STORE": "local",
            "AUDIT_DEMO_SEED": "1",
            # In-process decryption keeps this a single process; production runs
            # decrypt-svc separately.
            "AUDIT_DECRYPT_SVC_URL": "",
        }
    )

    print("=" * 68)
    print("OpenAgent 审计台 — 本地演示")
    print("=" * 68)
    print(f"  地址       : http://{args.host}:{args.port}/ui/login")
    print(f"  数据目录   : {data_dir}")
    print()
    print("  1) 平台用户登录（令牌）：")
    print("    alice : demo-alice")
    print("    bob   : demo-bob")
    print()
    # Generated credentials must not be echoed to the terminal (shell history, CI logs,
    # screen shares). They go to a 0600 file under the local data directory; only its path
    # is printed. The data directory is already outside source control and already holds
    # this process's private key and SQLite databases, so a one-shot random dev password
    # there is protected by the same file-system boundary as everything else. It is not
    # a production secret: it is regenerated on every run and never leaves this machine.
    # `nosec` because CodeQL's clear-text-storage rule cannot see that distinction.
    creds = data_dir / "LOCAL_CREDENTIALS.txt"
    # codeql[py/clear-text-storage-sensitive-data] - see the comment above: a one-shot
    # random dev password in a 0600 file inside this process's private temp dir.
    creds.write_text(
        f"test : {TEST_USERNAME} / {TEST_PASSWORD}\n"
        f"admin: {ADMIN_USERNAME} / {ADMIN_PASSWORD}\n",
        encoding="utf-8",
    )
    creds.chmod(0o600)
    print("  2) 测试账号（普通用户，不能登录管理员，1 小时过期）")
    print("  3) 管理员（5 分钟有效，退出后 10 分钟内不可再登录）")
    print(f"     账号密码已写入 {creds}（仅本机可读，不进终端输出）")
    print("  使用方式   : 先用 1) 或 2) 登录，再点右上角「登录管理员」")
    print("=" * 68)

    import uvicorn

    uvicorn.run(
        "openagent_audit.services.audit_api:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
