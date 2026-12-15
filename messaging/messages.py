"""Member 6: encrypt-then-MAC for chat messages (Architecture.md 8).

    iv, ct = AES-128-<mode>(aes_key, utf-8 text)        (CBC uses PKCS#7 padding, CFB none)
    tag    = HMAC-SHA256(hmac_key, iv ‖ ct)
    body   = {from, mode, iv, ciphertext, hmac}           (binary fields base64)

The receiver checks the tag first (constant-time compare) and decrypts only if it matches.
"""

from aes.modes import aes_cbc_decrypt, aes_cbc_encrypt, aes_cfb_decrypt, aes_cfb_encrypt
from common.encoding import b64d, b64e
from common.errors import IntegrityError
from common.steps import emit
from sha256_hmac.hmac_sha256 import hmac_equal, hmac_sha256

IV_BYTES = 16
_ENCRYPT = {"CBC": aes_cbc_encrypt, "CFB": aes_cfb_encrypt}
_DECRYPT = {"CBC": aes_cbc_decrypt, "CFB": aes_cfb_decrypt}


def seal(session, sender: str, text: str) -> dict:
    """Encrypt and authenticate `text` for the session's peer; returns the /message body."""
    iv, ciphertext = _ENCRYPT[session.mode](session.aes_key, text.encode("utf-8"))
    tag = hmac_sha256(session.hmac_key, iv + ciphertext)
    emit("HMAC", "HMAC-SHA256 tag computed", f"over IV ‖ ciphertext: {tag[:8].hex()}…")
    return {"from": sender, "mode": session.mode, "iv": b64e(iv),
            "ciphertext": b64e(ciphertext), "hmac": b64e(tag)}


def open_message(session, request) -> str:
    """Check and decrypt a /message body. ValueError: malformed (400); IntegrityError: bad tag (401)."""
    if request.mode != session.mode:
        raise ValueError(f"message uses AES-{request.mode} but the session uses AES-{session.mode}")
    iv, ciphertext, tag = b64d(request.iv), b64d(request.ciphertext), b64d(request.hmac)
    if len(iv) != IV_BYTES:
        raise ValueError("IV must be 16 bytes")
    if not hmac_equal(tag, hmac_sha256(session.hmac_key, iv + ciphertext)):
        raise IntegrityError("HMAC mismatch: the message was altered in transit or the keys do not match")
    emit("HMAC", f"HMAC OK (message from {session.peer})", f"tag {tag[:8].hex()}… matches IV ‖ ciphertext")
    plaintext = _DECRYPT[session.mode](session.aes_key, iv, ciphertext)  # ValueError on bad padding
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("decrypted message is not UTF-8 text") from None
