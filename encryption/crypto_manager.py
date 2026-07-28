"""
crypto_manager.py
------------------
Provides symmetric AES encryption (via the `cryptography` package's
Fernet recipe, which is AES-128-CBC + HMAC under the hood) for chat
messages and control handshakes.

The key is derived from the user-configured `network_password` using
PBKDF2-HMAC-SHA256 with a fixed application salt. Every device on the
LAN must be configured with the same network password to decrypt one
another's traffic - this doubles as a simple "unauthorized device"
guard: peers that don't share the password cannot complete the AUTH
handshake in networking/peer_server.py.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Fixed application-level salt. This is not secret; it only ensures the
# derived key is specific to ConnectShare rather than a raw password hash.
_APP_SALT = b"ConnectShare-P2P-Salt-v1"
AUTH_CHALLENGE = "CONNECTSHARE_AUTH_OK"

logger = logging.getLogger("ConnectShare.Crypto")


class CryptoManager:
    """Encapsulates key derivation and encrypt/decrypt operations."""

    def __init__(self, network_password: str) -> None:
        self._fernet = Fernet(self._derive_key(network_password))

    # ------------------------------------------------------------------ #
    @staticmethod
    def _derive_key(password: str) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_APP_SALT,
            iterations=100_000,
        )
        raw_key = kdf.derive(password.encode("utf-8"))
        return base64.urlsafe_b64encode(raw_key)

    # ------------------------------------------------------------------ #
    def encrypt_text(self, plaintext: str) -> str:
        """Encrypt a UTF-8 string, returning a base64 token (as str)."""
        token = self._fernet.encrypt(plaintext.encode("utf-8"))
        return token.decode("ascii")

    def decrypt_text(self, token: str) -> Optional[str]:
        """Decrypt a token produced by encrypt_text. Returns None on failure."""
        try:
            data = self._fernet.decrypt(token.encode("ascii"))
            return data.decode("utf-8")
        except (InvalidToken, ValueError, UnicodeDecodeError) as exc:
            logger.warning("Failed to decrypt payload: %s", exc)
            return None

    def make_auth_token(self) -> str:
        """Build the encrypted handshake token proving password ownership."""
        return self.encrypt_text(AUTH_CHALLENGE)

    def verify_auth_token(self, token: str) -> bool:
        """Validate a peer's handshake token against our shared secret."""
        decrypted = self.decrypt_text(token)
        return decrypted == AUTH_CHALLENGE

    @staticmethod
    def hash_password(password: str) -> str:
        """One-way hash used for optional per-transfer file passwords."""
        return hashlib.sha256(password.encode("utf-8")).hexdigest()

    @staticmethod
    def verify_password(password: str, expected_hash: str) -> bool:
        return hmac.compare_digest(CryptoManager.hash_password(password), expected_hash)