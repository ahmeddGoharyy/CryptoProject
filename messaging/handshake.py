"""Member 6: handshake, initiator and responder sides (Architecture.md 7).

The initiator chooses the key exchange (kex) and the cipher mode, both fixed for the session:
  DH  (7a) signed ephemeral Diffie-Hellman: each side signs its DH value with its RSA key.
  RSA (7b) key transport: the initiator encrypts a random secret to the responder's certified RSA
           key and signs it; the responder proves it decrypted the secret with an HMAC "confirm".

Before trusting a signature each side fetches the peer's certificate from the CA and verifies it
(pki.verify.fetch_and_verify: CA signature -> dates -> subject); any failure aborts.

Every signature covers a transcript: a label, both identities, kex, mode and the key material, each
field length-prefixed so two different transcripts can never encode to the same bytes:
  DH-1   initiator signs  (initiator, responder, kex, mode, g^a)
  DH-2   responder signs  (initiator, responder, kex, mode, g^a, g^b)
  RSA-1  initiator signs  (initiator, responder, kex, mode, wrapped_key)
  RSA-CONFIRM  responder sends hmac_sha256(hmac_key, (initiator, responder, kex, mode, wrapped_key))
Signing kex and mode stops a man in the middle from downgrading the choice; signing the
identities stops a signed value from being replayed to another instance; signing g^a in DH-2 ties
the responder's answer to this handshake only.
"""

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

DH_BYTES = (DH_P.bit_length() + 7) // 8  # 256: DH values travel and are signed at a fixed length
SECRET_BYTES = 32
KEX_NAMES = {"DH": "signed Diffie-Hellman", "RSA": "RSA key transport"}


def transcript(label: str, *fields: bytes) -> bytes:
    out = bytearray()
    for item in (label.encode(), *fields):
        out += len(item).to_bytes(4, "big") + item
    return bytes(out)


def _ids(initiator: str, responder: str, kex: str, mode: str):
    return (initiator.encode(), responder.encode(), kex.encode(), mode.encode())


def dh_bytes(value: int) -> bytes:
    return value.to_bytes(DH_BYTES, "big")


def _short(data: bytes, n: int = 8) -> str:
    return data[:n].hex() + "…"


def key_check(aes_key: bytes, hmac_key: bytes) -> str:
    """A short fingerprint of the session keys. Both GUIs show the same value; it reveals nothing."""
    return sha256(b"key-check" + aes_key + hmac_key)[:4].hex()


def _established(peer, kex, mode, aes_key, hmac_key, initiator) -> Session:
    emit(
        "HANDSHAKE",
        f"Secure session with {peer} established",
        f"{KEX_NAMES[kex]}, AES-128-{mode} + HMAC-SHA256; "
        f"key check value {key_check(aes_key, hmac_key)}; "
        f"AES key = {aes_key.hex()}; HMAC key = {hmac_key.hex()}",
    )
    return Session(peer=peer, kex=kex, mode=mode, aes_key=aes_key, hmac_key=hmac_key, initiator=initiator)


def _peer_response_error(peer: str, status: int, body: dict) -> HandshakeError:
    reason = client.detail(body) or "no detail"
    if status == 401:
        return HandshakeError(f"{peer} rejected the handshake: {reason}")
    return HandshakeError(f"{peer} answered the handshake with HTTP {status}: {reason}")


# ---------------------------------------------------------------- initiator


def initiate(identity: str, priv, peer: str, peer_url: str, kex: str, mode: str, verify_peer) -> Session:
    """Run the handshake with `peer` and return the new Session.

    verify_peer(peer_id) -> peer RSA public key; raises CertError / CAUnavailableError.
    Raises HandshakeError when the peer's answer does not check out, PeerUnavailableError when
    the peer cannot be reached.
    """
    if kex not in KEX_NAMES or mode not in ("CBC", "CFB"):
        raise ValueError("kex must be DH or RSA and mode CBC or CFB")
    if peer == identity:
        raise ValueError("cannot start a handshake with yourself")
    emit("HANDSHAKE", f"Handshake with {peer} started", f"you chose {KEX_NAMES[kex]} and AES-128-{mode} for this session")
    peer_pub = verify_peer(peer)
    ids = _ids(identity, peer, kex, mode)

    if kex == "DH":
        a, g_a = dh_generate_keypair()
        signature = rsa_sign(priv, transcript("DH-1", *ids, dh_bytes(g_a)))
        emit("HANDSHAKE", "Sending signed DH value g^a", f"g^a = {_short(dh_bytes(g_a))}, RSA signature over kex‖mode‖g^a")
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
        if not rsa_verify(peer_pub, transcript("DH-2", *ids, dh_bytes(g_a), g_b_bytes), peer_sig):
            raise HandshakeError(f"{peer}'s signature over its DH value is invalid")
        emit("HANDSHAKE", f"{peer}'s DH value g^b received, signature OK",
             f"g^b = {_short(g_b_bytes)}, verified with the key from {peer}'s certificate")
        try:
            secret = dh_shared_secret(a, bytes_to_int(g_b_bytes))
        except ValueError as exc:
            raise HandshakeError(f"{peer}'s DH value is invalid: {exc}") from None
        aes_key, hmac_key = derive_keys(secret)
        return _established(peer, kex, mode, aes_key, hmac_key, initiator=True)

    secret = secrets.token_bytes(SECRET_BYTES)
    emit("KEYGEN", "Random 256-bit session secret generated", "from the OS random source (secrets.token_bytes)")
    wrapped = rsa_encrypt(peer_pub, secret)
    signature = rsa_sign(priv, transcript("RSA-1", *ids, wrapped))
    emit("HANDSHAKE", f"Sending wrapped secret to {peer}",
         f"RSA-OAEP with {peer}'s certified key, {len(wrapped)} bytes; RSA signature over kex‖mode‖wrapped")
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
    if not hmac_equal(confirm, hmac_sha256(hmac_key, transcript("RSA-CONFIRM", *ids, wrapped))):
        raise HandshakeError(f"{peer}'s key confirmation does not match (key mismatch)")
    emit("HMAC", f"Key confirmation from {peer} OK", f"{peer} decrypted the same secret (HMAC {_short(confirm)})")
    return _established(peer, kex, mode, aes_key, hmac_key, initiator=True)


# ---------------------------------------------------------------- responder


def respond(identity: str, priv, request, verify_peer):
    """Answer a /handshake request. Returns (Session, response body dict).

    Raises ValueError for malformed values (400), CertError / HandshakeError when the peer cannot
    be authenticated (401), CAUnavailableError when the CA is offline (503).
    """
    peer, kex, mode = request.from_, request.kex, request.mode
    if peer == identity:
        raise ValueError("a handshake from yourself is not allowed")
    signature = b64d(request.signature)
    emit("HANDSHAKE", f"Handshake request from {peer}", f"{peer} chose {KEX_NAMES[kex]} and AES-128-{mode}")
    peer_pub = verify_peer(peer)
    ids = _ids(peer, identity, kex, mode)

    if kex == "DH":
        g_a_bytes = b64d(request.dh_pub)
        if len(g_a_bytes) != DH_BYTES:
            raise ValueError("dh_pub has the wrong length")
        if not rsa_verify(peer_pub, transcript("DH-1", *ids, g_a_bytes), signature):
            raise HandshakeError(f"{peer}'s signature over its DH value is invalid")
        emit("HANDSHAKE", f"{peer}'s DH value g^a received, signature OK",
             f"g^a = {_short(g_a_bytes)}, verified with the key from {peer}'s certificate")
        b, g_b = dh_generate_keypair()
        secret = dh_shared_secret(b, bytes_to_int(g_a_bytes))  # ValueError for an invalid value -> 400
        reply_sig = rsa_sign(priv, transcript("DH-2", *ids, g_a_bytes, dh_bytes(g_b)))
        emit("HANDSHAKE", "Sending signed DH value g^b", f"g^b = {_short(dh_bytes(g_b))}, RSA signature over kex‖mode‖g^a‖g^b")
        aes_key, hmac_key = derive_keys(secret)
        session = _established(peer, kex, mode, aes_key, hmac_key, initiator=False)
        return session, {"from": identity, "dh_pub": b64e(dh_bytes(g_b)), "signature": b64e(reply_sig)}

    wrapped = b64d(request.wrapped_key)
    if not rsa_verify(peer_pub, transcript("RSA-1", *ids, wrapped), signature):
        raise HandshakeError(f"{peer}'s signature over the wrapped secret is invalid")
    emit("HANDSHAKE", f"{peer}'s wrapped secret received, signature OK",
         f"{len(wrapped)} bytes, verified with the key from {peer}'s certificate")
    try:
        secret = rsa_decrypt(priv, wrapped)
    except ValueError:
        raise HandshakeError("the wrapped secret does not decrypt with our private key (key mismatch)") from None
    if len(secret) != SECRET_BYTES:
        raise HandshakeError("the wrapped secret has the wrong length")
    aes_key, hmac_key = derive_keys(secret)
    confirm = hmac_sha256(hmac_key, transcript("RSA-CONFIRM", *ids, wrapped))
    emit("HMAC", "Key confirmation computed", f"HMAC-SHA256 over kex‖mode‖wrapped = {_short(confirm)}")
    session = _established(peer, kex, mode, aes_key, hmac_key, initiator=False)
    return session, {"from": identity, "confirm": b64e(confirm)}
