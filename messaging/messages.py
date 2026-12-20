# Message protection with encrypt-then-MAC: AES-128 (CBC or CFB) for secrecy, HMAC-SHA256 for integrity.

from aes.modes import aes_cbc_decrypt, aes_cbc_encrypt, aes_cfb_decrypt, aes_cfb_encrypt
from common.encoding import b64d, b64e
from common.errors import IntegrityError
from common.steps import emit
from sha256_hmac.hmac_sha256 import hmac_equal, hmac_sha256

IV_BYTES = 16
_ENCRYPT = {"CBC": aes_cbc_encrypt, "CFB": aes_cfb_encrypt}
_DECRYPT = {"CBC": aes_cbc_decrypt, "CFB": aes_cfb_decrypt}


def seal(session, sender: str, text: str) -> dict:
    """Encrypt text with the session's AES key and mode, then add an HMAC over IV || ciphertext."""
    iv, ciphertext = _ENCRYPT[session.mode](session.aes_key, text.encode("utf-8"))
    tag = hmac_sha256(session.hmac_key, iv + ciphertext)
    emit("HMAC", "HMAC-SHA256 tag computed", "over IV ‖ ciphertext", {"HMAC tag": tag})
    return {"from": sender, "mode": session.mode, "iv": b64e(iv),
            "ciphertext": b64e(ciphertext), "hmac": b64e(tag)}


def open_message(session, request) -> str:
    """Check the HMAC first and only then decrypt. Raises IntegrityError if the tag does not match."""
    if request.mode != session.mode:
        raise ValueError(f"message uses AES-{request.mode} but the session uses AES-{session.mode}")
    iv, ciphertext, tag = b64d(request.iv), b64d(request.ciphertext), b64d(request.hmac)
    if len(iv) != IV_BYTES:
        raise ValueError("IV must be 16 bytes")
    # Tampered data is rejected before it ever reaches the decryption code.
    if not hmac_equal(tag, hmac_sha256(session.hmac_key, iv + ciphertext)):
        raise IntegrityError("HMAC mismatch: the message was altered in transit or the keys do not match")
    emit("HMAC", f"HMAC OK (message from {session.peer})", "tag matches IV ‖ ciphertext", {"HMAC tag": tag})
    plaintext = _DECRYPT[session.mode](session.aes_key, iv, ciphertext)
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("decrypted message is not UTF-8 text") from None
