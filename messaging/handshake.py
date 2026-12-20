# The two authenticated key exchanges. The initiator chooses kex (DH or RSA) and the cipher mode (CBC or CFB);
# every signature covers both choices, so an attacker cannot downgrade them.

import secrets

from common.encoding import b64d, b64e, bytes_to_int
from common.errors import HandshakeError
from common.steps import emit
from messaging import client
from messaging.session import Session
from rsa_dh.dh import DH_P, dh_generate_keypair, dh_shared_secret
from rsa_dh.kdf import derive_keys
from rsa_dh.rsa import rsa_decrypt, rsa_encrypt, rsa_sign, rsa_verify
from sha256_hmac.hmac_sha256 import hmac_equal, hmac_sha256
from sha256_hmac.sha256 import sha256

# DH values are sent and signed as exactly 256 bytes.
DH_BYTES = (DH_P.bit_length() + 7) // 8
# Size of the random secret in RSA key transport.
SECRET_BYTES = 32
KEX_NAMES = {"DH": "signed Diffie-Hellman", "RSA": "RSA key transport"}


def transcript(label: str, *fields: bytes) -> bytes:
    """Encode a label and fields as (4-byte length || bytes) each: the exact bytes that get signed or MACed."""
    out = bytearray()
    # The length prefixes make the encoding unambiguous: fields cannot be shifted to forge a match.
    for item in (label.encode(), *fields):
        out += len(item).to_bytes(4, "big") + item
    return bytes(out)


def _ids(initiator: str, responder: str, kex: str, mode: str):
    """Who is talking and what they chose; included in every signature."""
    return (initiator.encode(), responder.encode(), kex.encode(), mode.encode())


def dh_bytes(value: int) -> bytes:
    """A DH value as a fixed 256-byte string."""
    return value.to_bytes(DH_BYTES, "big")


def key_check(aes_key: bytes, hmac_key: bytes) -> str:
    """A short fingerprint of the session keys. Both GUIs show it, so a user can see the keys match without revealing them."""
    return sha256(b"key-check" + aes_key + hmac_key)[:4].hex()


def _established(peer, kex, mode, aes_key, hmac_key, initiator) -> Session:
    """Report the finished handshake and build the Session."""
    emit(
        "HANDSHAKE",
        f"Secure session with {peer} established",
        f"{KEX_NAMES[kex]}, AES-128-{mode} + HMAC-SHA256; key check value {key_check(aes_key, hmac_key)}",
        # The session keys are shown in the GUI so the demo can compare them on both sides.
        {"AES key": aes_key, "HMAC key": hmac_key},
    )
    return Session(peer=peer, kex=kex, mode=mode, aes_key=aes_key, hmac_key=hmac_key, initiator=initiator)


def _peer_response_error(peer: str, status: int, body: dict) -> HandshakeError:
    reason = client.detail(body) or "no detail"
    if status == 401:
        return HandshakeError(f"{peer} rejected the handshake: {reason}")
    return HandshakeError(f"{peer} answered the handshake with HTTP {status}: {reason}")


def initiate(identity: str, priv, peer: str, peer_url: str, kex: str, mode: str, verify_peer) -> Session:
    """Run the handshake as the initiator and return the new Session."""
    if kex not in KEX_NAMES or mode not in ("CBC", "CFB"):
        raise ValueError("kex must be DH or RSA and mode CBC or CFB")
    if peer == identity:
        raise ValueError("cannot start a handshake with yourself")
    emit("HANDSHAKE", f"Handshake with {peer} started", f"you chose {KEX_NAMES[kex]} and AES-128-{mode} for this session")
    peer_pub = verify_peer(peer)
    # Check the peer's certificate first; its public key verifies the peer's signature below.
    ids = _ids(identity, peer, kex, mode)

    if kex == "DH":
        # Signed DH: send g^a signed with our RSA key.
        a, g_a = dh_generate_keypair()
        signature = rsa_sign(priv, transcript("DH-1", *ids, dh_bytes(g_a)))
        emit("HANDSHAKE", "Sending signed DH value g^a", "RSA signature over kex‖mode‖g^a",
             {"g^a": dh_bytes(g_a), "Signature": signature})
        status, body = client.post_handshake(peer_url, {
            "from": identity, "kex": kex, "mode": mode,
            "dh_pub": b64e(dh_bytes(g_a)), "signature": b64e(signature)})
        if status != 200:
            raise _peer_response_error(peer, status, body)
        try:
            if body.get("from") != peer:
                raise ValueError(f"answer came from {body.get('from')!r}")
            g_b_bytes = b64d(body["dh_pub"])
            peer_sig = b64d(body["signature"])
        except (KeyError, ValueError) as exc:
            raise HandshakeError(f"malformed handshake answer from {peer}: {exc}") from None
        if len(g_b_bytes) != DH_BYTES:
            raise HandshakeError(f"{peer}'s DH value has the wrong length")
        # The peer's signature covers our g^a and its g^b, tying its answer to our request.
        if not rsa_verify(peer_pub, transcript("DH-2", *ids, dh_bytes(g_a), g_b_bytes), peer_sig):
            raise HandshakeError(f"{peer}'s signature over its DH value is invalid")
        emit("HANDSHAKE", f"{peer}'s DH value g^b received, signature OK",
             f"verified with the key from {peer}'s certificate", {"g^b": g_b_bytes, "Signature": peer_sig})
        try:
            # Both sides now compute g^ab without it ever being sent.
            secret = dh_shared_secret(a, bytes_to_int(g_b_bytes))
        except ValueError as exc:
            raise HandshakeError(f"{peer}'s DH value is invalid: {exc}") from None
        aes_key, hmac_key = derive_keys(secret)
        return _established(peer, kex, mode, aes_key, hmac_key, initiator=True)

    # RSA key transport: pick a random secret and encrypt it with the peer's certified public key.
    secret = secrets.token_bytes(SECRET_BYTES)
    emit("KEYGEN", "Random 256-bit session secret generated", "from the OS random source (secrets.token_bytes)",
         {"Session secret": secret})
    wrapped = rsa_encrypt(peer_pub, secret)
    # Signing the wrapped secret proves it came from us.
    signature = rsa_sign(priv, transcript("RSA-1", *ids, wrapped))
    emit("HANDSHAKE", f"Sending wrapped secret to {peer}",
         f"RSA-OAEP with {peer}'s certified key, {len(wrapped)} bytes; RSA signature over kex‖mode‖wrapped",
         {"Wrapped secret": wrapped, "Signature": signature})
    status, body = client.post_handshake(peer_url, {
        "from": identity, "kex": kex, "mode": mode,
        "wrapped_key": b64e(wrapped), "signature": b64e(signature)})
    if status != 200:
        raise _peer_response_error(peer, status, body)
    aes_key, hmac_key = derive_keys(secret)
    try:
        if body.get("from") != peer:
            raise ValueError(f"answer came from {body.get('from')!r}")
        confirm = b64d(body["confirm"])
    except (KeyError, ValueError) as exc:
        raise HandshakeError(f"malformed handshake answer from {peer}: {exc}") from None
    # The confirmation proves the peer decrypted the same secret and derived the same keys.
    if not hmac_equal(confirm, hmac_sha256(hmac_key, transcript("RSA-CONFIRM", *ids, wrapped))):
        raise HandshakeError(f"{peer}'s key confirmation does not match (key mismatch)")
    emit("HMAC", f"Key confirmation from {peer} OK", f"{peer} decrypted the same secret",
         {"Confirmation HMAC": confirm})
    return _established(peer, kex, mode, aes_key, hmac_key, initiator=True)


def respond(identity: str, priv, request, verify_peer):
    """Answer a handshake request as the responder. Returns (Session, reply body)."""
    peer, kex, mode = request.from_, request.kex, request.mode
    if peer == identity:
        raise ValueError("a handshake from yourself is not allowed")
    signature = b64d(request.signature)
    emit("HANDSHAKE", f"Handshake request from {peer}", f"{peer} chose {KEX_NAMES[kex]} and AES-128-{mode}")
    peer_pub = verify_peer(peer)
    # Check the initiator's certificate before trusting anything it sent.
    ids = _ids(peer, identity, kex, mode)

    if kex == "DH":
        g_a_bytes = b64d(request.dh_pub)
        if len(g_a_bytes) != DH_BYTES:
            raise ValueError("dh_pub has the wrong length")
        if not rsa_verify(peer_pub, transcript("DH-1", *ids, g_a_bytes), signature):
            raise HandshakeError(f"{peer}'s signature over its DH value is invalid")
        emit("HANDSHAKE", f"{peer}'s DH value g^a received, signature OK",
             f"verified with the key from {peer}'s certificate", {"g^a": g_a_bytes, "Signature": signature})
        # The initiator's signature checked out: make our own DH pair and the shared secret.
        b, g_b = dh_generate_keypair()
        secret = dh_shared_secret(b, bytes_to_int(g_a_bytes))
        # Sign g^a and g^b together so our answer cannot be reused in another handshake.
        reply_sig = rsa_sign(priv, transcript("DH-2", *ids, g_a_bytes, dh_bytes(g_b)))
        emit("HANDSHAKE", "Sending signed DH value g^b", "RSA signature over kex‖mode‖g^a‖g^b",
             {"g^b": dh_bytes(g_b), "Signature": reply_sig})
        aes_key, hmac_key = derive_keys(secret)
        session = _established(peer, kex, mode, aes_key, hmac_key, initiator=False)
        return session, {"from": identity, "dh_pub": b64e(dh_bytes(g_b)), "signature": b64e(reply_sig)}

    wrapped = b64d(request.wrapped_key)
    if not rsa_verify(peer_pub, transcript("RSA-1", *ids, wrapped), signature):
        raise HandshakeError(f"{peer}'s signature over the wrapped secret is invalid")
    emit("HANDSHAKE", f"{peer}'s wrapped secret received, signature OK",
         f"{len(wrapped)} bytes, verified with the key from {peer}'s certificate",
         {"Wrapped secret": wrapped, "Signature": signature})
    try:
        # Only we can unwrap it, with our private key.
        secret = rsa_decrypt(priv, wrapped)
    except ValueError:
        raise HandshakeError("the wrapped secret does not decrypt with our private key (key mismatch)") from None
    if len(secret) != SECRET_BYTES:
        raise HandshakeError("the wrapped secret has the wrong length")
    aes_key, hmac_key = derive_keys(secret)
    # Prove to the initiator that we got the same keys.
    confirm = hmac_sha256(hmac_key, transcript("RSA-CONFIRM", *ids, wrapped))
    emit("HMAC", "Key confirmation computed", "HMAC-SHA256 over kex‖mode‖wrapped", {"Confirmation HMAC": confirm})
    session = _established(peer, kex, mode, aes_key, hmac_key, initiator=False)
    return session, {"from": identity, "confirm": b64e(confirm)}
