"""All members: end-to-end test: CA + two instances, enroll, handshake, send message.

The CA app and two instance apps (alice, bob) run in-process. Every HTTP call the code makes (to
the CA or to a peer) is routed by URL to the right app through FastAPI's TestClient, so the full
protocol runs with real requests and the team's own RSA, DH, AES, SHA-256 and HMAC, without
starting servers. Only two things are shortened for speed: RSA keys are 1024 bits, and the CA and
instances share a clock the test can move forward to expire certificates.
"""

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from ca.config import CAConfig
from ca.core import load_or_create_ca
from ca.server import create_app as create_ca_app
from common import steps
from common.encoding import b64d, b64e
from common.errors import CertError, HandshakeError
from messaging.node import Node
from messaging.server import create_app
from messaging.ui import UIHub, mount_ui
from pki import config as pki_config
from pki import storage, verify

VALIDITY = 300
CA_URL = "http://ca.test"


class Clock:
    def __init__(self):
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self):
        return self.now


@pytest.fixture
def world(tmp_path, monkeypatch):
    clock = Clock()
    config_dir, data_dir = tmp_path / "config", tmp_path / "data"
    config_dir.mkdir()
    tokens = {"alice": "alice-token", "bob": "bob-token"}
    ca = load_or_create_ca(data_dir=data_dir / "ca", clock=clock,
                           config=CAConfig(enrollment_tokens=tokens, cert_validity_seconds=VALIDITY, key_bits=1024))
    (config_dir / "root_ca.crt").write_bytes(ca.root_cert)  # the launcher's local copy
    monkeypatch.setattr(pki_config, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(storage, "DATA_DIR", data_dir)
    monkeypatch.setattr(verify, "_now", clock)

    apps = {CA_URL: TestClient(create_ca_app(ca))}
    instances = {}
    for name in ("alice", "bob"):
        hub = UIHub(name, 0)
        node = Node(name, hub)
        app = create_app(name, node)
        mount_ui(app, hub)
        hub.on_handshake, hub.on_send, hub.on_renew = node.start_handshake, node.send, node.renew
        url = f"http://{name}.test"
        apps[url] = TestClient(app)
        (config_dir / f"{name}.json").write_text(json.dumps({
            "identity": name, "port": 0, "ca_url": CA_URL, "enrollment_token": tokens[name],
            "root_ca_cert": str(config_dir / "root_ca.crt"), "rsa_bits": 1024}))
        instances[name] = (hub, node, url)
    for hub, _, _ in instances.values():
        hub.set_peers({name: url for name, (_, _, url) in instances.items()})

    real_request = httpx.request

    def route(method, url, json=None, timeout=None, **kwargs):
        for base, app in apps.items():
            if url.startswith(base):
                return app.request(method, url[len(base):], json=json)
        return real_request(method, url, json=json, timeout=timeout, **kwargs)  # e.g. a closed port

    monkeypatch.setattr(httpx, "request", route)
    monkeypatch.setattr(httpx, "post", lambda url, json=None, timeout=None: route("POST", url, json=json))

    events = []
    record = lambda c, t, d="": events.append((c, t))  # noqa: E731
    callbacks = [record] + [hub.step for hub, _, _ in instances.values()]  # one process: both GUIs see all steps
    for callback in callbacks:
        steps.subscribe(callback)

    class World:
        pass

    w = World()
    w.ca, w.clock, w.instances, w.events, w.data_dir = ca, clock, instances, events, data_dir
    yield w
    for callback in callbacks:
        steps.unsubscribe(callback)


def ui(world, name, path, body=None):
    return httpx.post(f"{world.instances[name][2]}{path}", json=body)


def history(world, name, peer):
    return [m["text"] for m in world.instances[name][0].snapshot()["history"].get(peer, [])]


def test_full_flow_enroll_handshake_message_renew(world):
    alice_hub, alice, _ = world.instances["alice"]
    bob_hub, bob, _ = world.instances["bob"]

    # 1. Initialization: each instance generates its RSA key, sends a CSR and stores its certificate.
    for node in (alice, bob):
        cert = node.check_certificate()
        assert cert["issuer"] == "Project Root CA"
    assert alice_hub.snapshot()["cert"]["status"] == "VALID"
    assert (world.data_dir / "alice" / "alice.key").exists()
    assert not (world.data_dir / "ca" / "issued" / "alice.key").exists()  # private keys stay home

    # 2. Signed DH handshake chosen in alice's GUI, then a CBC message each way.
    r = ui(world, "alice", "/ui/handshake", {"peer": "bob", "kex": "DH", "mode": "CBC"})
    assert r.status_code == 200, r.text
    assert bob_hub.session("alice") == {"kex": "DH", "mode": "CBC"}
    assert ui(world, "alice", "/ui/send", {"peer": "bob", "text": "Hello Bob"}).status_code == 200
    assert ui(world, "bob", "/ui/send", {"peer": "alice", "text": "Hello Alice"}).status_code == 200
    assert "Hello Bob" in history(world, "bob", "alice")
    assert "Hello Alice" in history(world, "alice", "bob")

    # 3. Bob starts an RSA key-transport session with CFB; it replaces the old one on both sides.
    assert ui(world, "bob", "/ui/handshake", {"peer": "alice", "kex": "RSA", "mode": "CFB"}).status_code == 200
    assert alice.sessions.get("bob").mode == "CFB"
    assert ui(world, "alice", "/ui/send", {"peer": "bob", "text": "over CFB"}).status_code == 200
    assert history(world, "bob", "alice")[-1] == "over CFB"

    # 4. Every kind of crypto step reached the GUI step log.
    categories = {c for c, _ in world.events}
    assert {"KEYGEN", "CERT", "HANDSHAKE", "ENCRYPT", "DECRYPT", "HMAC"} <= categories
    shown = {s["category"] for s in bob_hub.snapshot()["steps"]}
    assert {"CERT", "HANDSHAKE", "DECRYPT", "HMAC"} <= shown

    # 5. Certificates expire: the CA refuses bob's, so alice aborts the handshake.
    world.clock.now += timedelta(seconds=VALIDITY + 1)
    with pytest.raises(CertError, match="expired"):
        alice.verify_peer("bob")
    r = ui(world, "alice", "/ui/handshake", {"peer": "bob", "kex": "DH", "mode": "CBC"})
    assert r.status_code == 502  # alice renews her own certificate first, then bob's check fails

    # 6. Bob renews (as his background check would) and the handshake works again.
    old_serial = bob_hub.snapshot()["cert"]["serial"]
    bob.check_certificate()
    assert bob_hub.snapshot()["cert"]["serial"] != old_serial
    assert ui(world, "alice", "/ui/handshake", {"peer": "bob", "kex": "DH", "mode": "CFB"}).status_code == 200
    assert ui(world, "alice", "/ui/send", {"peer": "bob", "text": "after renewal"}).status_code == 200
    assert history(world, "bob", "alice")[-1] == "after renewal"


def test_tampered_message_over_http_is_rejected(world):
    _, alice, _ = world.instances["alice"]
    _, bob, bob_url = world.instances["bob"]
    alice.check_certificate()
    bob.check_certificate()
    alice.start_handshake("bob", "DH", "CBC")

    from messaging.messages import seal

    body = seal(alice.sessions.get("bob"), "alice", "transfer 10")
    tag = bytearray(b64d(body["hmac"]))
    tag[0] ^= 0xFF
    body["hmac"] = b64e(bytes(tag))
    r = httpx.post(f"{bob_url}/message", json=body)
    assert r.status_code == 401
    assert history(world, "bob", "alice") == []


def test_handshake_to_instance_without_certificate_fails(world):
    _, alice, _ = world.instances["alice"]
    alice.check_certificate()  # bob never enrolled
    with pytest.raises(CertError, match="no certificate for bob"):
        alice.start_handshake("bob", "DH", "CBC")


def test_ca_down_mid_session_does_not_break_existing_session(world):
    _, alice, _ = world.instances["alice"]
    _, bob, _ = world.instances["bob"]
    alice.check_certificate()
    bob.check_certificate()
    alice.start_handshake("bob", "RSA", "CBC")
    pki_alice = json.loads((pki_config.CONFIG_DIR / "alice.json").read_text())
    pki_alice["ca_url"] = "http://127.0.0.1:9"  # CA unreachable from now on
    (pki_config.CONFIG_DIR / "alice.json").write_text(json.dumps(pki_alice))
    alice.send("bob", "session keys do not need the CA")
    assert history(world, "bob", "alice")[-1] == "session keys do not need the CA"
    with pytest.raises(Exception) as info:
        alice.verify_peer("bob")
    assert "CA unreachable" in str(info.value)
    assert not isinstance(info.value, HandshakeError)


def test_revocation_during_a_session(world):
    _, alice, _ = world.instances["alice"]
    bob_hub, bob, _ = world.instances["bob"]
    alice.check_certificate()
    old_bob = bob.check_certificate()
    alice.start_handshake("bob", "DH", "CBC")

    # The CA administrator revokes bob's certificate (CA admin page -> Revoke): peers stop trusting it.
    world.ca.revoke("bob", "keyCompromise")
    with pytest.raises(CertError, match="revoked"):
        alice.start_handshake("bob", "DH", "CBC")

    # Bob clicks Renew: his revoked key is refused, so he gets a new key pair and a new certificate.
    bob.renew()
    assert bob_hub.snapshot()["cert"]["serial"] != str(old_bob["serial"])
    assert storage.load_keypair("bob")[0] != old_bob["rsa_pub"]

    # A new handshake verifies bob's new certificate, and messages flow again.
    alice.start_handshake("bob", "DH", "CBC")
    alice.send("bob", "after revocation")
    assert history(world, "bob", "alice")[-1] == "after revocation"


def test_admin_renewal_reaches_the_instance(world):
    bob_hub, bob, _ = world.instances["bob"]
    first = bob.check_certificate()
    world.clock.now += timedelta(seconds=120)
    world.ca.reissue("bob")
    world.clock.now += timedelta(seconds=VALIDITY - 119)  # bob's own copy has expired
    bob.refresh()  # what the page's next poll does
    assert bob_hub.snapshot()["cert"]["serial"] != str(first["serial"])
    assert bob_hub.snapshot()["cert"]["status"] == "VALID"
