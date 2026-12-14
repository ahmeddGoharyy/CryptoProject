# E2E Messaging App: Architecture Reference

Team reference for the End-to-End Messaging Application. See `ProjectDesc.md` for the official requirements.

**Choices made:** Python · RSA (signatures + certificates) · Diffie-Hellman (key exchange) · AES-128 (CBC + CFB) · SHA-256 / HMAC-SHA256 · FastAPI + Uvicorn (HTTP servers) · httpx (HTTP client) · Tkinter (GUI)

**Requirement from ProjectDesc:** every cryptographic step must be shown in the GUI. This covers handshakes, key generation, and certificate activity. See §12.

---

## 1. System Overview

Three separate processes run on `localhost`, each on its own port. Each messaging instance is **both a server** that receives handshakes and messages **and a client** that calls the CA and other instances.

```
                    ┌──────────────────────────────────────┐
                    │      CA SERVER  ·  localhost:5000    │
                    │  FastAPI + Uvicorn                   │
                    │  CA RSA key pair + root_ca.crt       │
                    │  store of issued certificates        │
                    │  API: /enroll  /renew  /certificate  │
                    └───────▲──────────────────────▲───────┘
      enroll / renew /      │                      │      enroll / renew /
      fetch bob's cert      │                      │      fetch alice's cert
                            │                      │
┌───────────────────────────┴─────┐      ┌─────────┴───────────────────────┐
│ INSTANCE A "alice"              │      │ INSTANCE B "bob"                │
│ localhost:5001                  │      │ localhost:5002                  │
│                                 │      │                                 │
│  Tkinter GUI (main thread)      │      │  Tkinter GUI (main thread)      │
│  FastAPI app (Uvicorn thread)   │◄────►│  FastAPI app (Uvicorn thread)   │
│   /handshake  /message          │ HTTP │   /handshake  /message          │
│                                 │ POST │                                 │
│  data/alice/: key + cert        │      │  data/bob/: key + cert          │
│  config/root_ca.crt             │      │  config/root_ca.crt             │
└─────────────────────────────────┘      └─────────────────────────────────┘
         ▲                                                  ▲
         └──── signed DH handshake + encrypted messages ────┘
```

The root certificate (`root_ca.crt`) is **copied to `config/` by hand** at setup time. This copy is the trusted initial configuration. The certificate is never downloaded over the network.

---

## 2. Layered Structure of One Instance

```
┌─────────────────────────────────────────────────────────────┐
│  GUI (Tkinter, main thread)                       Member 6  │
│  identity · cert status · peer list · chat                  │
│  crypto-steps panel · error pop-ups                         │
└──────────────────────────▲──────────────────────────────────┘
                           │ queue (thread-safe) + common/steps.py events
┌──────────────────────────┴──────────────────────────────────┐
│  Messaging layer  (messaging/)                    Member 6  │
│  FastAPI app run by Uvicorn in a background thread          │
│  /handshake, /message · httpx client for outgoing calls     │
│  Session table: peer_id → AES key, HMAC key                 │
└──────────────────────────▲──────────────────────────────────┘
                           │
┌──────────────────────────┴──────────────────────────────────┐
│  PKI client / instance initialization  (pki/)     Member 5  │
│  config load · key generation · CSR · enroll / renew        │
│  local key & cert storage · fetch + verify peer cert        │
└──────────────────────────▲──────────────────────────────────┘
                           │
┌──────────────────────────┴──────────────────────────────────┐
│  Crypto library (from scratch)                              │
│  rsa_dh/ (Member 1) · aes/ (Member 2) · sha256_hmac/ (M3)   │
└─────────────────────────────────────────────────────────────┘
```

The CA server (Member 4, `ca/`) uses the same crypto library and has its own FastAPI app.

---

## 3. Project Folder Layout

Each member works in **their own top-level folder**, and their tests live in that folder's `tests/`. Shared code lives in `common/`. Agree on it on day 1 and change it only after telling the team.

```
CryptoProject/
├── common/                    # SHARED: all members agree on these
│   ├── encoding.py            # base64, int <-> bytes helpers
│   ├── errors.py              # CertError, CAUnavailableError, HandshakeError, IntegrityError, ...
│   ├── steps.py               # crypto-step events shown in the GUI (§12)
│   └── x509_codec.py          # Members 4 + 5: X.509 / CSR encoding & parsing (no signing here)
│
├── rsa_dh/                    # MEMBER 1: RSA + Diffie-Hellman (from scratch)
│   ├── primes.py              # Miller-Rabin, prime generation, modular inverse
│   ├── rsa.py                 # keygen, encrypt/decrypt, sign/verify
│   ├── dh.py                  # group params (RFC 3526), keygen, shared secret
│   ├── kdf.py                 # derive_keys: secret -> AES key + HMAC key
│   └── tests/
│
├── aes/                       # MEMBER 2: AES-128 (from scratch)
│   ├── aes_core.py            # S-box, key expansion, rounds, inverse rounds
│   ├── padding.py             # PKCS#7
│   ├── modes.py               # CBC + CFB
│   └── tests/                 # FIPS-197 vectors
│
├── sha256_hmac/               # MEMBER 3: SHA-256 + HMAC (from scratch)
│   ├── sha256.py
│   ├── hmac_sha256.py
│   └── tests/                 # "abc", empty string, RFC 4231 HMAC vectors
│
├── ca/                        # MEMBER 4: Certificate Authority server
│   ├── server.py              # FastAPI app + entry point (python -m ca.server)
│   ├── core.py                # CA keys, root cert, CSR checks, signing, renewal
│   ├── store.py               # issued-certificate store
│   ├── schemas.py             # Pydantic request/response models
│   └── tests/                 # fastapi.testclient.TestClient tests
│
├── pki/                       # MEMBER 5: instance initialization + PKI client
│   ├── config.py              # load config/<identity>.json
│   ├── storage.py             # local key/cert storage in data/<identity>/
│   ├── enrollment.py          # ensure_certificate: enroll or renew
│   ├── verify.py              # fetch_and_verify peer certificate
│   └── tests/
│
├── messaging/                 # MEMBER 6: instance server, networking, GUI
│   ├── main.py                # entry point (python -m messaging.main --id alice)
│   ├── server.py              # FastAPI app: /handshake, /message
│   ├── client.py              # httpx calls to peers
│   ├── handshake.py           # signed DH, initiator + responder
│   ├── session.py             # session table (thread-safe)
│   ├── schemas.py             # Pydantic request/response models
│   ├── gui.py                 # Tkinter
│   └── tests/
│
├── tests/                     # ALL: end-to-end test (CA + two instances)
├── config/                    # committed settings (trusted initial configuration)
│   ├── ca.json                # CA port, cert validity, enrollment tokens per identity
│   ├── alice.json, bob.json   # identity, port, CA URL, own enrollment token, root cert path
│   ├── peers.json             # {"alice": "http://localhost:5001", "bob": "http://localhost:5002"}
│   └── root_ca.crt            # copied here by hand after the CA's first run (not committed)
├── data/                      # runtime, not committed
│   ├── ca/                    # ca.key, root_ca.crt, issued/<identity>.crt
│   └── alice/, bob/           # <id>.key, <id>.crt (private key never leaves this folder)
├── Docs/
├── requirements.txt
└── CLAUDE.md
```

**Import rule:** members import each other only through the public functions in §4, for example `from rsa_dh.rsa import rsa_sign` or `from sha256_hmac.sha256 import sha256`. Never reach into another member's internal helpers.

---

## 4. Module Interfaces (agree on day 1)

```python
# rsa_dh/rsa.py  (Member 1)
rsa_generate_keypair(bits=2048) -> (pub, priv)        # pub=(n, e), priv=(n, d)
rsa_encrypt(pub, m: bytes) -> bytes
rsa_decrypt(priv, c: bytes) -> bytes
rsa_sign(priv, data: bytes) -> bytes                  # signs sha256(data)
rsa_verify(pub, data: bytes, sig: bytes) -> bool

# rsa_dh/dh.py, rsa_dh/kdf.py  (Member 1)
DH_P, DH_G                                            # fixed safe-prime group (RFC 3526 2048-bit)
dh_generate_keypair() -> (priv: int, pub: int)
dh_shared_secret(my_priv: int, peer_pub: int) -> bytes
derive_keys(secret: bytes) -> (aes_key: 16 bytes, hmac_key: 32 bytes)

# aes/modes.py  (Member 2)
aes_cbc_encrypt(key, plaintext) -> (iv, ciphertext)
aes_cbc_decrypt(key, iv, ciphertext) -> plaintext
aes_cfb_encrypt(key, plaintext) -> (iv, ciphertext)
aes_cfb_decrypt(key, iv, ciphertext) -> plaintext

# sha256_hmac/  (Member 3)
sha256(data: bytes) -> bytes                          # 32 bytes
hmac_sha256(key: bytes, data: bytes) -> bytes

# pki/  (Member 5)
ensure_certificate(identity) -> cert                  # enroll or renew if needed
fetch_and_verify(peer_id) -> peer_rsa_pub             # raises CertError on any failure

# common/steps.py  (shared)
emit(category, title, detail="")                      # report a crypto step to the GUI
subscribe(callback)                                   # GUI registers once
```

---

## 5. HTTP API Reference

Both servers are FastAPI apps run with Uvicorn. Request and response bodies are Pydantic models defined in each folder's `schemas.py`. FastAPI also serves interactive API docs at `/docs` on each server, which helps with testing and the demo.

**Status-code note:** FastAPI answers invalid bodies with `422` by default. Both apps must register an exception handler for `RequestValidationError` that returns **`400`**, so the codes below hold. Raise `HTTPException(status_code=..., detail=...)` for the other errors.

### CA server (`localhost:5000`): Member 4

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| POST | `/enroll` | `{csr, token}` | `201 {certificate}` | 400 malformed CSR · 401 bad token · 403 identity not allowed · 409 already enrolled |
| POST | `/renew` | `{csr, token}` | `200 {certificate}` | 400 · 401 · 404 no previous cert |
| GET | `/certificate/{identity}` | — | `200 {certificate}` | 404 unknown identity · 410 expired |
| GET | `/health` | — | `200` | — |

### Messaging instance (`localhost:5001`, `5002`, …): Member 6

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| POST | `/handshake` | `{from, dh_pub, signature}` | `200 {from, dh_pub, signature}` | 400 malformed · 401 cert/signature check failed |
| POST | `/message` | `{from, mode, iv, ciphertext, hmac}` | `200 {status: "delivered"}` | 400 malformed · 401 HMAC mismatch · 409 no session (handshake needed) |

`mode` is `"CBC"` or `"CFB"`. Binary fields are base64-encoded in JSON. `from` is a Python keyword, so the Pydantic models declare it as `from_: str = Field(alias="from")`.

### Threading inside an instance

Tkinter must own the main thread. `messaging/main.py` therefore starts `uvicorn.Server(uvicorn.Config(app, port=...))` in a daemon thread and then runs the Tk main loop. Route handlers never touch Tkinter widgets directly. They put events on a `queue.Queue`, and the GUI polls that queue with `root.after(...)`.

---

## 6. Flow 1: Startup and Certificate Enrollment (Members 4 + 5)

```
 INSTANCE (alice)                LOCAL STORAGE              CA SERVER
 ────────────────                ─────────────              ─────────
                                                            [first run]
                                                            generate CA RSA keys
                                                            + self-signed root_ca.crt
 [root_ca.crt copied by hand to config/ = trusted config]

 1. load data/alice/ key + cert ──────► read
 2. no key pair?
      rsa_generate_keypair()
      save alice.key ────────────────► data/alice/alice.key   (never leaves the instance)

 3a. NO CERTIFICATE:
      build CSR {id: alice, rsa_pub}, sign it with alice.key
      POST /enroll {csr, token} ─────────────────────────────►
                                                            check CSR signature
                                                            check token allows "alice"
                                                            build X.509, rsa_sign(CA key)
      ◄───────────────────────────────────────── 201 {certificate}
      save alice.crt ────────────────► data/alice/alice.crt

 3b. CERTIFICATE EXPIRED:
      POST /renew {csr, token} ──────────────────────────────►
      ◄───────────────────────────────────────── 200 {renewed certificate}
      overwrite alice.crt ───────────► data/alice/alice.crt

 3c. CERTIFICATE VALID:  ready
```

Every numbered step emits a `KEYGEN` or `CERT` event that the GUI displays.

---

## 7. Flow 2: Certificate Check and Key Exchange (Members 1, 5, 6)

This is authenticated (signed) Diffie-Hellman. Certificates carry the **RSA** public key, and each side signs its DH value with its RSA private key. That blocks man-in-the-middle attacks.

```
 ALICE :5001                        CA :5000                        BOB :5002
 ───────────                        ────────                        ─────────
 GET /certificate/bob ─────────────►
 ◄───────────────────────────── bob.crt
 verify: CA signature (root_ca.crt)
         dates valid, subject == "bob"
 extract bob_rsa_pub
 (any check fails → ABORT + GUI error)

 (a, g^a) = dh_generate_keypair()
 POST /handshake {from: alice, dh_pub: g^a,
                  sig: rsa_sign(alice_key, g^a)} ─────────────────────────►
                                    ◄──────────── GET /certificate/alice
                                    alice.crt ───────────────────────────►
                                                     verify alice.crt → alice_rsa_pub
                                                     rsa_verify(alice_rsa_pub, g^a, sig)
                                                     (b, g^b) = dh_generate_keypair()
                                                     secret = (g^a)^b
 ◄──────────────────────── 200 {from: bob, dh_pub: g^b,
                                sig: rsa_sign(bob_key, g^b)}
 rsa_verify(bob_rsa_pub, g^b, sig)
 secret = (g^b)^a

 BOTH SIDES: derive_keys(secret) → aes_key, hmac_key
             stored in session table under the peer's id
```

Both GUIs show each step: cert fetched, each verification check, DH values generated, signature verified, and session keys derived.

---

## 8. Flow 3: Sending a Message (Members 2, 3, 6)

```
 ALICE GUI        ALICE INSTANCE                      BOB INSTANCE              BOB GUI
 ─────────        ──────────────                      ────────────              ───────
 "Hello Bob" ───► iv, ct = aes_cbc_encrypt(aes_key, msg)
   (mode CBC)     tag = hmac_sha256(hmac_key, iv + ct)
                  POST /message {from, mode, iv, ct, hmac: tag} ──►
                                                      recompute HMAC
                                                      ├─ match:
                                                      │   msg = aes_cbc_decrypt(...)
                  ◄──────────────────── 200 delivered │   queue.put(alice, msg) ──► shown
                                                      │                             in chat
                                                      └─ mismatch / no session:
                  ◄──────────────────── 401 / 409
 error pop-up ◄── (on 409: redo handshake, then resend)
```

---

## 9. Certificate Lifecycle

```
 [start]
    │
    ▼
 ┌───────────────┐   CSR sent (/enroll)   ┌────────────────┐
 │ NoCertificate │ ─────────────────────► │ PendingEnroll  │
 │               │ ◄───────────────────── │                │
 └───────────────┘   rejected (401/403)   └───────┬────────┘
                                                  │ CA signs + issues
                                                  ▼
                                          ┌────────────────┐
                    ┌───────────────────► │     Valid      │
                    │  CA issues renewed  └───────┬────────┘
                    │  certificate                │ validity period ends
                    │                             ▼
           ┌────────┴───────┐  CSR sent   ┌────────────────┐
           │  PendingRenew  │ ◄────────── │    Expired     │
           │                │ ──────────► │                │
           └────────────────┘  rejected   └────────────────┘
                                 (/renew)
```

Peers check certificates every time they fetch one, in this order: **signature → validity dates → identity match**. If any check fails, the handshake stops.

---

## 10. Certificate Contents (X.509)

| Field | Value |
|---|---|
| Subject | `CN=alice` |
| Issuer | `CN=Project Root CA` |
| Serial number | random / incrementing |
| Validity | `not_before` → `not_after` (short period, e.g. 300 s from `config/ca.json`, to demo renewal) |
| Public key | alice's RSA public key (n, e) |
| Signature | `rsa_sign(CA_priv, sha256(tbs_certificate))` (our own RSA) |

ProjectDesc allows a standard library for X.509/CSR **encoding and parsing**. All signing and verification uses our own RSA and SHA-256. This code lives in `common/x509_codec.py`.

**Library choice:** `cryptography`'s certificate builder needs its own private-key object to sign, so it cannot attach a signature made by our RSA. Use `asn1crypto` instead. It lets us build the `tbs_certificate`, sign its DER bytes with `rsa_sign`, and set `signature_value` ourselves.

---

## 11. Error Handling Map

| Situation | Where | Response |
|---|---|---|
| Malformed JSON / missing fields | CA, instance | `400` (via `RequestValidationError` handler) |
| Bad enrollment token / identity not allowed | CA | `401` / `403` |
| Unknown identity requested | CA | `404` |
| CA unreachable (`httpx.ConnectError`) | Instance | GUI error "CA offline", retry option |
| Peer cert: bad signature / expired / wrong subject | Instance | abort handshake, GUI error |
| Handshake signature invalid | Instance | `401`, abort |
| HMAC mismatch (tampered message / key mismatch) | Instance | `401`, message dropped |
| Message with no session | Instance | `409` → sender redoes handshake |
| Peer instance offline | Instance | GUI error "peer unreachable" |

The exception classes live in `common/errors.py`. Raise them in `pki/` and `messaging/`, and map them to HTTP codes in the FastAPI apps.

---

## 12. Showing Crypto Steps in the GUI

ProjectDesc requires that **all cryptographic steps be shown in the GUI**: handshakes, key generation, and certificate activity.

- Any module calls `common.steps.emit(category, title, detail)` at each meaningful step. Categories are `KEYGEN`, `CERT`, `HANDSHAKE`, `ENCRYPT`, `DECRYPT`, `HMAC`, and `ERROR`.
- The GUI calls `common.steps.subscribe(...)` once and shows the events in a scrolling "Crypto steps" panel, using shortened hex for keys, IVs, and digests.
- Emit high-level steps, not per-round internals. Good examples: "RSA 2048-bit key pair generated (n = 0x…)", "CSR signed", "Cert signature OK", "DH g^a sent", "Session keys derived", "AES-CBC encrypt, IV = …", "HMAC OK".
- The CA has no GUI. It reports its steps (CSR checked, certificate signed, renewal) in its console log.

---

## 13. Team Ownership

| Member | Owns | Folder |
|---|---|---|
| 1 | RSA + Diffie-Hellman (from scratch), key derivation | `rsa_dh/` |
| 2 | AES-128 with CBC + CFB, padding, test vectors | `aes/` |
| 3 | SHA-256 + HMAC, test vectors, compiles crypto docs | `sha256_hmac/` |
| 4 | CA server: root cert, CSR checks, signing, renewal, retrieval API | `ca/` (+ `common/x509_codec.py` with M5) |
| 5 | Instance initialization + PKI client: keygen, CSR, enroll/renew, storage, peer cert verification | `pki/` (+ `common/x509_codec.py` with M4) |
| 6 | Messaging server + networking: handshake, send/receive, errors, GUI | `messaging/` |
| All | Shared helpers, end-to-end test | `common/`, `tests/` |

---

## 14. Setup and Running the Demo

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# terminal 1: CA (first run creates data/ca/root_ca.crt)
python -m ca.server
cp data/ca/root_ca.crt config/root_ca.crt       # trusted initial configuration

# terminal 2: Alice  (reads config/alice.json)
python -m messaging.main --id alice

# terminal 3: Bob    (reads config/bob.json)
python -m messaging.main --id bob
```

Two GUI windows open. Pick the peer, send a message, and watch it arrive decrypted on the other side, with every crypto step listed in the steps panel.

Tests:

```bash
pytest                                  # everything
pytest aes/                             # one member's tests
pytest aes/tests/test_aes.py::test_name # a single test
```

**Failure demos for the presentation:** stop the CA · wait for a short-lived cert to expire (auto-renewal) · tamper with a cert file (signature fails) · edit ciphertext in transit (HMAC fails).
