
import os
import base64
import secrets
import hashlib
from urllib.parse import quote

from sqlalchemy import create_engine, text
from cryptography.fernet import Fernet

email = "admin@wasteguard.com"

database_url = os.environ["DATABASE_URL"]
signing_key = os.environ["TOKEN_SIGNING_KEY"]

engine = create_engine(database_url)

secret = base64.b32encode(
    secrets.token_bytes(20)
).decode().rstrip("=")

cipher = Fernet(
    base64.urlsafe_b64encode(
        hashlib.sha256(
            (signing_key + ":wasteguard-mfa").encode()
        ).digest()
    )
)

with engine.begin() as conn:
    user = conn.execute(
        text("""
            SELECT u.id
            FROM users u
            JOIN user_roles ur ON ur.user_id = u.id
            JOIN roles r ON r.id = ur.role_id
            WHERE lower(u.email) = lower(:email)
              AND r.code = 'ADMIN'
        """),
        {"email": email}
    ).first()

    if not user:
        raise SystemExit("Admin account not found. No changes made.")

    conn.execute(
        text("""
            UPDATE users
            SET mfa_secret_enc = :secret,
                mfa_required = true
            WHERE id = :id
        """),
        {
            "secret": cipher.encrypt(secret.encode()).decode(),
            "id": user.id
        }
    )

print("\nMFA reset successful.")
print("Add this account to your authenticator app:")
print(
    f"otpauth://totp/WasteGuard%20AI:{quote(email)}"
    f"?secret={secret}&issuer=WasteGuard%20AI"
    "&algorithm=SHA1&digits=6&period=30"
)
