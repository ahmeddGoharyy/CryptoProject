"""Member 6: /handshake and /message tests (HMAC mismatch -> 401, no session -> 409).

Two instances, alice and bob, run in-process with fastapi's TestClient; messaging.client's HTTP
calls are routed between them. Certificate checks are replaced by a table of known RSA public keys
(pki has its own tests), so these tests are about the handshake and message protocol only.
"""

import pytest
from fastapi.testclient import TestClient

from common.encoding import b64d, b64e
from common.errors import CertError, HandshakeError, IntegrityError
from messaging import handshake as hs
from messaging.node import Node
from messaging.server import create_app
from messaging.ui import UIHub, mount_ui
from pki import storage
from rsa_dh.rsa import rsa_generate_keypair

_KEYS = {}


def keypair(name):
    if name not in _KEYS:
        _KEYS[name] = rsa_generate_keypair(1024)
    return _KEYS[name]


class Instance:
    def __init__(self, name, pubs):
        self.name = name
        self.hub = UIHub(name, 0)
        self.node = Node(name, self.hub)
        self.node.check_certificate = lambda: None  # certificate upkeep is pki's job, tested there
        self.node.verify_peer = self._verify
        self.pubs = pubs
        self.app = create_app(name, self.node)
        mount_ui(self.app, self.hub)
        self.hub.on_handshake, self.hub.on_send = self.node.start_handshake, self.node.send
        self.http = TestClient(self.app)
        self.errors = []
        original_error = self.hub.error
        self.hub.error = lambda title, msg: (self.errors.append((title, msg)), original_error(title, msg))

    def _verify(self, peer):
        if peer not in self.pubs:
            raise CertError(f"the CA has no certificate for {peer}")
        return self.pubs[peer]

    def history(self, peer):
        return self.hub.snapshot()["history"].get(peer, [])


@pytest.fixture
def pair(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DATA_DIR", tmp_path)
    pubs = {}
    for name in ("alice", "bob", "mallory"):
        pub, priv = keypair(name)
        storage.save_keypair(name, pub, priv)
        pubs[name] = pub
    alice, bob = Instance("alice", pubs), Instance("bob", pubs)
    instances = {"http://alice.test": alice, "http://bob.test": bob}
    for inst in instances.values():
        inst.hub.set_peers({"alice": "http://alice.test", "bob": "http://bob.test"})
    sent = []

    def route(url, json=None, timeout=None):
        base, path = url.rsplit("/", 1)
        sent.append((path, json))
        return instances[base].http.post(f"/{path}", json=json)

    monkeypatch.setattr("messaging.client.httpx.post", route)
    return alice, bob, sent


def session_keys(inst, peer):
    s = inst.node.sessions.get(peer)
    return (s.kex, s.mode, s.aes_key, s.hmac_key)


# ---------------------------------------------------------------- handshakes


@pytest.mark.parametrize("kex", ["DH", "RSA"])
@pytest.mark.parametrize("mode", ["CBC", "CFB"])
def test_handshake_then_message(pair, kex, mode):
    alice, bob, _ = pair
    r = alice.http.post("/ui/handshake", json={"peer": "bob", "kex": kex, "mode": mode})
    assert r.status_code == 200, r.text
    assert session_keys(alice, "bob") == session_keys(bob, "alice")
    assert bob.hub.session("alice") == {"kex": kex, "mode": mode}  # responder GUI shows the choice

    r = alice.http.post("/ui/send", json={"peer": "bob", "text": "Hello Bob ✓"})
    assert r.status_code == 200, r.text
    assert [m["text"] for m in bob.history("alice")] == ["Hello Bob ✓"]
    assert bob.history("alice")[0]["mode"] == mode

    bob.http.post("/ui/send", json={"peer": "alice", "text": "Hi Alice"})
    assert alice.history("bob")[-1]["text"] == "Hi Alice"


def test_the_wire_carries_no_plaintext(pair):
    alice, _, sent = pair
    alice.node.start_handshake("bob", "DH", "CBC")
    alice.node.send("bob", "top secret")
    path, body = sent[-1]
    assert path == "message"
    assert b"top secret" not in b64d(body["ciphertext"])
    assert "top secret" not in str(body)


def test_handshake_aborts_when_peer_certificate_fails(pair):
    alice, bob, sent = pair
    del alice.pubs["bob"]
    with pytest.raises(CertError):
        alice.node.start_handshake("bob", "DH", "CBC")
    assert sent == []  # nothing is sent to a peer whose certificate did not verify
    assert alice.node.sessions.get("bob") is None


def test_responder_rejects_unverifiable_initiator_with_401(pair):
    alice, bob, _ = pair
    del bob.pubs["alice"]
    with pytest.raises(HandshakeError, match="rejected"):
        alice.node.start_handshake("bob", "RSA", "CFB")
    assert bob.errors and "rejected" in bob.errors[-1][0]


def _signed_dh_request(sender, receiver, kex="DH", mode="CBC"):
    from rsa_dh.dh import dh_generate_keypair
    from rsa_dh.rsa import rsa_sign

    _, g_a = dh_generate_keypair()
    sig = rsa_sign(keypair(sender)[1], hs.transcript("DH-1", sender.encode(), receiver.encode(),
                                                     kex.encode(), mode.encode(), hs.dh_bytes(g_a)))
    return {"from": sender, "kex": kex, "mode": mode, "dh_pub": b64e(hs.dh_bytes(g_a)), "signature": b64e(sig)}


def test_valid_signed_request_is_accepted(pair):
    _, bob, _ = pair
    r = bob.http.post("/handshake", json=_signed_dh_request("alice", "bob"))
    assert r.status_code == 200, r.text
    assert set(r.json()) == {"from", "dh_pub", "signature"}


def test_downgrading_the_mode_breaks_the_signature(pair):
    _, bob, _ = pair
    body = _signed_dh_request("alice", "bob", mode="CBC")
    body["mode"] = "CFB"  # man in the middle changes the initiator's choice
    assert bob.http.post("/handshake", json=body).status_code == 401
    assert bob.node.sessions.get("alice") is None


def test_impersonation_with_another_key_is_401(pair):
    _, bob, _ = pair
    body = _signed_dh_request("mallory", "bob")
    body["from"] = "alice"  # signed with mallory's key, claims to be alice
    assert bob.http.post("/handshake", json=body).status_code == 401


def test_signed_request_cannot_be_replayed_to_another_instance(pair):
    alice, _, _ = pair
    body = _signed_dh_request("mallory", "bob")  # mallory's request was meant for bob
    assert alice.http.post("/handshake", json=body).status_code == 401


def test_forged_dh_answer_is_detected_by_initiator(pair, monkeypatch):
    alice, bob, _ = pair
    real = bob.node.handle_handshake

    def tampered(request):
        answer = real(request)
        g_b = bytearray(b64d(answer["dh_pub"]))
        g_b[-1] ^= 1
        answer["dh_pub"] = b64e(bytes(g_b))
        return answer

    bob.node.handle_handshake = tampered
    with pytest.raises(HandshakeError, match="signature"):
        alice.node.start_handshake("bob", "DH", "CBC")
    assert alice.node.sessions.get("bob") is None


@pytest.mark.parametrize("body", [
    {"from": "alice", "kex": "DH", "mode": "CBC", "signature": "AA=="},                        # no dh_pub
    {"from": "alice", "kex": "RSA", "mode": "CBC", "dh_pub": "AA==", "signature": "AA=="},     # wrong field
    {"from": "alice", "kex": "ECDH", "mode": "CBC", "dh_pub": "AA==", "signature": "AA=="},    # unknown kex
    {"from": "alice", "kex": "DH", "mode": "ECB", "dh_pub": "AA==", "signature": "AA=="},      # unknown mode
    {"from": "alice", "kex": "DH", "mode": "CBC", "dh_pub": "%%%", "signature": "AA=="},       # bad base64
    {"from": "bob", "kex": "DH", "mode": "CBC", "dh_pub": "AA==", "signature": "AA=="},        # from itself
])
def test_malformed_handshake_is_400(pair, body):
    _, bob, _ = pair
    assert bob.http.post("/handshake", json=body).status_code == 400


# ---------------------------------------------------------------- messages


def test_message_without_session_is_409(pair):
    _, bob, _ = pair
    body = {"from": "alice", "mode": "CBC", "iv": b64e(bytes(16)), "ciphertext": b64e(bytes(16)), "hmac": b64e(bytes(32))}
    assert bob.http.post("/message", json=body).status_code == 409


def test_tampered_ciphertext_is_401_and_dropped(pair):
    alice, bob, _ = pair
    alice.node.start_handshake("bob", "DH", "CBC")
    from messaging.messages import seal

    body = seal(alice.node.sessions.get("bob"), "alice", "pay 10")
    ct = bytearray(b64d(body["ciphertext"]))
    ct[0] ^= 0x01
    body["ciphertext"] = b64e(bytes(ct))
    assert bob.http.post("/message", json=body).status_code == 401
    assert bob.history("alice") == []
    assert "dropped" in bob.errors[-1][0]


def test_message_in_the_wrong_mode_is_400(pair):
    alice, bob, _ = pair
    alice.node.start_handshake("bob", "DH", "CBC")
    from messaging.messages import seal

    body = seal(alice.node.sessions.get("bob"), "alice", "hi")
    body["mode"] = "CFB"
    assert bob.http.post("/message", json=body).status_code == 400


@pytest.mark.parametrize("change", [{"iv": "%%"}, {"iv": b64e(bytes(8))}, {"ciphertext": ""}, {"hmac": None}])
def test_malformed_message_is_400(pair, change):
    alice, bob, _ = pair
    alice.node.start_handshake("bob", "DH", "CBC")
    from messaging.messages import seal

    body = seal(alice.node.sessions.get("bob"), "alice", "hi")
    body.update(change)
    assert bob.http.post("/message", json=body).status_code == 400


def test_key_mismatch_drops_session_on_sender(pair):
    alice, bob, _ = pair
    alice.node.start_handshake("bob", "DH", "CBC")
    s = bob.node.sessions.get("alice")
    from messaging.session import Session

    bob.node.sessions.set(Session(peer="alice", kex=s.kex, mode=s.mode, aes_key=s.aes_key,
                                  hmac_key=bytes(32), initiator=False))  # bob's keys no longer match
    with pytest.raises(IntegrityError):
        alice.node.send("bob", "hello")
    assert alice.node.sessions.get("bob") is None
    assert alice.hub.session("bob") is None


def test_sender_is_told_to_redo_handshake_when_peer_lost_its_session(pair):
    alice, bob, _ = pair
    alice.node.start_handshake("bob", "RSA", "CFB")
    bob.node.sessions.drop("alice")  # for example bob restarted
    from messaging.session import NoSessionError

    with pytest.raises(NoSessionError, match="Run the handshake again"):
        alice.node.send("bob", "still there?")
    assert alice.node.sessions.get("bob") is None and alice.hub.session("bob") is None
    alice.node.start_handshake("bob", "RSA", "CFB")
    alice.node.send("bob", "still there?")
    assert bob.history("alice")[-1]["text"] == "still there?"


def test_send_without_session_in_gui_is_409(pair):
    alice, _, _ = pair
    assert alice.http.post("/ui/send", json={"peer": "bob", "text": "hi"}).status_code == 409


def test_health(pair):
    alice, _, _ = pair
    assert alice.http.get("/health").json() == {"status": "ok", "identity": "alice"}


def test_page_polling_returns_only_new_events(pair):
    alice, _, _ = pair
    refreshed = []
    alice.hub.on_refresh = lambda: refreshed.append(True)
    first = alice.http.get("/ui/state?full=1").json()  # first load: full history, no events
    assert first["events"] == [] and "steps" in first and refreshed
    alice.http.post("/ui/handshake", json={"peer": "bob", "kex": "DH", "mode": "CBC"})
    alice.http.post("/ui/send", json={"peer": "bob", "text": "hi"})
    update = alice.http.get(f"/ui/state?since={first['last_id']}").json()
    assert [e["data"]["text"] for e in update["events"] if e["kind"] == "message"] == ["hi"]
    assert update["sessions"] == {"bob": {"kex": "DH", "mode": "CBC"}}
    again = alice.http.get(f"/ui/state?since={update['last_id']}").json()
    assert again["events"] == []


def test_handshake_step_shows_shared_session_keys(pair):
    from common import steps

    alice, bob, _ = pair
    steps.subscribe(alice.hub.step)
    steps.subscribe(bob.hub.step)
    try:
        r = alice.http.post("/ui/handshake", json={"peer": "bob", "kex": "DH", "mode": "CBC"})
        assert r.status_code == 200, r.text
        s = alice.node.sessions.get("bob")
        for inst, peer in ((alice, "bob"), (bob, "alice")):
            established = [
                step for step in inst.hub.snapshot()["steps"]
                if step["category"] == "HANDSHAKE" and f"Secure session with {peer} established" in step["title"]
            ]
            assert established, f"missing established step on {inst.name}"
            detail = established[-1]["detail"]
            assert s.aes_key.hex() in detail
            assert s.hmac_key.hex() in detail
    finally:
        steps.unsubscribe(alice.hub.step)
        steps.unsubscribe(bob.hub.step)
