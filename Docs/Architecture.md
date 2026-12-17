# E2E Messaging App: Architecture Reference

Team reference for the End-to-End Messaging Application. See `ProjectDesc.md` for the official requirements.

**Choices made:** Python · RSA (signatures + certificates) · Diffie-Hellman (key exchange) · AES-128 (CBC + CFB) · SHA-256 / HMAC-SHA256 · FastAPI + Uvicorn (HTTP servers) · httpx (HTTP client) · web GUI (HTML/CSS/JS served by each instance's FastAPI app; the page polls its instance every second)

**Requirement from ProjectDesc:** every cryptographic step must be shown in the GUI. This covers handshakes, key generation, and certificate activity. See §12.

---

## 1. System Overview

Everything runs on `localhost`. One command (`python -m launcher`) starts the **app server**, and the app server starts the CA and every registered user as child processes:

| Port | Process | Started by | Folder |
|---|---|---|---|
| `55550` | **App server** (control panel + user directory) | you | `launcher/` (Member 6) |
| `55551` | **CA server** | app server | `ca/` (Member 4) |
| `55552`, `55553`, … | **User instances**, one per user, each serving its own chat GUI | app server, when a user is added | `messaging/` (Member 6) |

Each user instance is **both a server**, which receives handshakes and messages, **and a client**, which calls the CA and other instances.

```
                    ┌──────────────────────────────────────────────┐
                    │  APP SERVER  ·  localhost:55550               │
                    │  control panel: open / start / stop / add /  │
                    │  remove users and the CA                     │
                    │  user directory: GET /api/users              │
                    └──────┬──────────────────┬────────────────┬───┘
               starts      │   starts + polls │ peers   starts │ + polls peers
                           ▼                  ▼                ▼
┌───────────────────────────────┐  ┌──────────────────────┐  ┌──────────────────────┐
│ CA SERVER  ·  localhost:55551  │  │ USER "alice" · :55552 │  │ USER "bob" · :55553   │
│ CA RSA key pair, root_ca.crt  │  │ web GUI at :55552/    │  │ web GUI at :55553/    │
│ issued-certificate store      │◄─┤ /handshake /message  │◄►│ /handshake /message  │
│ /enroll /renew /certificate   │◄─┼──────────────────────┼──┤ data/bob/ key + cert │
└───────────────────────────────┘  │ data/alice/ key+cert │  └──────────────────────┘
                                   └──────────────────────┘
          enroll / renew / fetch peer certs          signed DH handshake + encrypted messages
```

**Adding a user** in the control panel does the following:
1. Checks the name.
2. Picks the next free port, starting at 55552.
3. Writes `config/<name>.json` with the identity, port, CA URL, directory URL and enrollment token.
4. Adds the token to `config/enrollment_tokens.json`, which the CA reads. The file is not committed, because every machine has its own users. The app server rebuilds it from the users' configs at each start.
5. Registers the user in `config/users.json`.
6. Starts `python -m messaging.main --id <name>`.

Running instances poll `GET :55550/api/users` every few seconds, so a new user appears in every peer list without a restart. **Removing a user** stops its process, revokes its token and deletes its config. Its keys in `data/<name>/` are kept.

**Reset everything** returns the machine to the state of a fresh clone. It stops the CA and all users, deletes everything in `data/`, all `config/<name>.json` files, `config/users.json`, `config/enrollment_tokens.json` and `config/root_ca.crt`, then starts a CA with a new key. It affects only the local machine. Use it when local keys, certificates and users no longer match.

**Root certificate:** after the CA's first run, the app server copies `data/ca/root_ca.crt` to `config/root_ca.crt`. This is a local file copy that stands in for the manual "trusted initial configuration" step. The certificate is never downloaded over the network.

**What the CA must support (Member 4):**
- Accept `--port` (the app server passes `--port 55551`), or read `port` from `config/ca.json`.
- Re-read `config/ca.json` and `config/enrollment_tokens.json` on every `/enroll` and `/renew`, because tokens are added while the CA is running.
- Serve `GET /health`, which the control panel uses for its status light.


---

## 2. Layered Structure of One Instance

```
┌─────────────────────────────────────────────────────────────┐
│  Web GUI (browser, messaging/static/)             Member 6  │
│  identity · cert status · peer list · chat                  │
│  crypto-steps panel · error toasts                          │
└──────────────────────────▲──────────────────────────────────┘
                           │ GET /ui/state (poll, 1 s) · POST /ui/send, /ui/handshake, /ui/renew
┌──────────────────────────┴──────────────────────────────────┐
│  UI hub  (messaging/ui.py)                        Member 6  │
│  page state + numbered events; fed by common/steps.py       │
└──────────────────────────▲──────────────────────────────────┘
                           │
┌──────────────────────────┴──────────────────────────────────┐
│  Messaging layer  (messaging/)                    Member 6  │
│  FastAPI app run by Uvicorn                                 │
│  /handshake, /message · httpx client for outgoing calls     │
│  Session table: peer_id → kex, mode, AES key, HMAC key      │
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
│   ├── errors.py              # CertError, CAUnavailableError, EnrollmentError, HandshakeError, PeerUnavailableError, IntegrityError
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
│   ├── ca_client.py           # httpx calls to the CA (/enroll, /renew, /certificate)
│   ├── enrollment.py          # ensure_certificate: enroll or renew; renew_now for the GUI button
│   ├── verify.py              # fetch_and_verify peer certificate (signature -> dates -> subject)
│   └── tests/
│
├── launcher/                  # MEMBER 6: app server / control panel on :55550
│   ├── __main__.py            # entry point (python -m launcher)
│   ├── app.py                 # FastAPI: control-panel API, user directory, child-process lifecycle
│   ├── registry.py            # users.json, per-user config, enrollment tokens, root-cert copy
│   ├── processes.py           # start/stop CA and user instances, logs to data/logs/
│   ├── static/                # index.html, launcher.css, launcher.js
│   └── tests/
│
├── messaging/                 # MEMBER 6: user instance server, networking, GUI
│   ├── main.py                # entry point (python -m messaging.main --id alice), started by the launcher
│   ├── server.py              # FastAPI app: /health, /handshake, /message
│   ├── node.py                # one instance: certificate upkeep, sessions, handshake/send/receive glue
│   ├── client.py              # httpx calls to peers
│   ├── handshake.py           # signed DH and RSA key transport, initiator + responder (§7)
│   ├── messages.py            # encrypt-then-MAC: AES-CBC/CFB + HMAC-SHA256 (§8)
│   ├── session.py             # session table: peer -> keys, kex, mode
│   ├── schemas.py             # Pydantic request/response models
│   ├── ui.py                  # web GUI: UIHub (state + events the page polls) and /ui/* routes
│   ├── static/                # index.html, style.css, app.js (no build step)
│   └── tests/
│
├── tests/                     # ALL: end-to-end test (CA + two instances)
├── config/                    # trusted initial configuration
│   ├── launcher.json          # committed: app server port 55550, CA port 55551, first user port 55552
│   ├── ca.json                # committed: CA port, cert validity
│   ├── enrollment_tokens.json # generated: {name: token}, written by the launcher, read by the CA (not committed)
│   ├── users.json             # generated: registered users [{name, port}] (not committed)
│   ├── <name>.json            # generated per user: identity, port, CA URL, directory URL, token (not committed)
│   └── root_ca.crt            # copied from data/ca/ by the launcher after the CA's first run (not committed)
├── data/                      # runtime, not committed
│   ├── ca/                    # ca.key, root_ca.crt, issued/<identity>.crt
│   ├── <name>/                # <name>.key, <name>.crt (private key never leaves this folder)
│   └── logs/                  # ca.log, user-<name>.log (child-process output)
├── Docs/
├── requirements.txt
└── CLAUDE.md
```

**Import rule:** members import each other only through the public functions in §4, for example `from rsa_dh.rsa import rsa_sign` or `from sha256_hmac.sha256 import sha256`. Never reach into another member's internal helpers.

---

## 4. Module Interfaces (agree on day 1)

```python
# rsa_dh/rsa.py  (Member 1)
rsa_generate_keypair(bits=2048) -> (pub, priv)        # pub=(n, e), priv=(p, q, d)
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
ensure_certificate(identity) -> cert                  # enroll or renew if needed; cert = parse_certificate() dict + "pem"
renew_now(identity) -> cert                           # GUI Renew button (the CA answers 409 while still valid)
fetch_and_verify(identity, peer_id) -> peer_rsa_pub   # identity = this instance (its CA URL + trusted root);
                                                      # raises CertError on any failure, CAUnavailableError if offline

# common/encoding.py  (shared)
b64e(data) -> str, b64d(text) -> bytes                # b64d raises ValueError on invalid base64
int_to_bytes(n) -> bytes, bytes_to_int(data) -> int

# common/steps.py  (shared)
emit(category, title, detail="")                      # report a crypto step to the GUI
subscribe(callback)                                   # the UI hub registers once (hub.step)
```

### 4.1 Shared contracts (proposed by Member 4, to be confirmed by Members 1 and 5)

ProjectDesc does not define these, so they are fixed here. Change them only after telling the team.

**RSA signatures (Member 1).** `rsa_sign` / `rsa_verify` use standard RSASSA-PKCS1-v1_5 with SHA-256 (the hash is wrapped in the usual DigestInfo before padding). The signature is big-endian bytes, as long as the modulus (256 bytes for a 2048-bit key). Certificates are marked `sha256WithRSAEncryption`. New keys are plain tuples `pub = (n, e)` and `priv = (p, q, d)`. Signing and decryption compute `n = p * q` for new keys and also accept the legacy `(n, d)` private tuple.

**`common/x509_codec.py` (Members 4 + 5).** Certificates and CSRs are PEM `bytes`. The codec only encodes and parses; it never signs. Times are timezone-aware UTC `datetime` objects.

```python
build_csr(identity, rsa_pub, rsa_priv) -> bytes     # M5 writes this: signs the CSR body with rsa_sign
parse_csr(csr_pem) -> {"identity": str, "rsa_pub": (n, e),
                       "tbs": bytes, "signature": bytes}   # M4 checks signature over tbs
build_tbs_certificate(subject, issuer, serial, not_before, not_after, rsa_pub, is_ca=False) -> bytes  # DER
assemble_certificate(tbs, signature) -> bytes        # PEM, signature = rsa_sign(ca_priv, tbs)
parse_certificate(cert_pem) -> {"subject": str, "issuer": str, "serial": int,
                                "not_before": datetime, "not_after": datetime, "is_ca": bool,
                                "rsa_pub": (n, e), "tbs": bytes, "signature": bytes}
```

To check a certificate: `rsa_verify(ca_pub, parsed["tbs"], parsed["signature"])`.

**Renewal rules (Member 4).** `/renew` is accepted only when the identity's stored certificate has expired, the token is valid, and the CSR signature is valid for that same identity. The CSR may carry a new public key. If the stored certificate is still valid, the CA answers 409. `/enroll` for an identity that already has a certificate also answers 409.

---

## 5. HTTP API Reference

All three servers are FastAPI apps run with Uvicorn. Request and response bodies are Pydantic models defined in each folder's `schemas.py`. FastAPI also serves interactive API docs at `/docs` on each server, which helps with testing and the demo.

**Status-code note:** FastAPI answers invalid bodies with `422` by default. Every app must register an exception handler for `RequestValidationError` that returns **`400`**, so the codes below hold. Raise `HTTPException(status_code=..., detail=...)` for the other errors.

### App server (`localhost:55550`): Member 6

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| GET | `/` | — | control panel page | — |
| GET | `/api/users` | — | `200 {users: [{name, url}]}`: the peer directory instances poll | — |
| GET | `/api/status` | — | `200 {ca, users, root_cert_trusted}` with process state + health per service | — |
| POST | `/api/users` | `{name}` | `201 {name, url}`: registered and started | 400 invalid name · 409 already exists |
| DELETE | `/api/users/{name}` | — | `200`: stopped, token revoked, config deleted | 404 |
| POST | `/api/users/{name}/start`, `/stop` | — | `200` | 404 |
| POST | `/api/ca/start`, `/api/ca/stop` | — | `200` | — |
| POST | `/api/reset` | `{confirm: "reset"}` | `200`: everything stopped and deleted, new CA started | 400 missing confirm · 409 a service was started outside the panel |

### CA server (`localhost:55551`): Member 4

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| POST | `/enroll` | `{csr, token}` | `201 {certificate}` | 400 malformed CSR · 401 bad token · 403 identity not allowed · 409 already enrolled |
| POST | `/renew` | `{csr, token}` | `200 {certificate}` | 400 · 401 · 404 no previous cert · 409 certificate not expired yet |
| GET | `/certificate/{identity}` | — | `200 {certificate}` | 404 unknown identity · 410 expired |
| GET | `/health` | — | `200` | — |
| GET | `/` | — | admin page: certificates, details, renew, revoke, revocation list, activity | — |
| GET | `/admin/api/overview` | — | `200 {root, certificates, revoked, not_enrolled, validity_seconds, reasons}` | — |
| POST | `/admin/api/certificates/{id}/renew` | — | `200` new certificate, same key, valid from now | 404 |
| POST | `/admin/api/certificates/{id}/revoke` | `{reason}` | `200` revocation entry | 400 unknown reason · 404 |
| GET | `/admin/api/certificates/{id}.crt` | — | PEM download | 404 |
| GET | `/admin/api/activity?after=N` | — | `200 {events}` | — |

`GET /certificate/{id}` answers `410 {detail, reason: "expired" | "revoked"}`. `/enroll` and `/renew` answer `403 {reason: "key_revoked"}` for a public key that was revoked. The admin routes have no login because everything runs on 127.0.0.1.

### User instance (`localhost:55552`, `55553`, …): Member 6

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| GET | `/health` | — | `200 {status, identity}` | — |
| POST | `/handshake` | DH: `{from, kex: "DH", mode, dh_pub, signature}` · RSA: `{from, kex: "RSA", mode, wrapped_key, signature}` | DH: `200 {from, dh_pub, signature}` · RSA: `200 {from, confirm}` | 400 malformed · 401 cert/signature check failed · 503 CA unreachable |
| POST | `/message` | `{from, mode, iv, ciphertext, hmac}` | `200 {status: "delivered"}` | 400 malformed or mode ≠ session mode · 401 HMAC mismatch · 409 no session (handshake needed) |

`kex` is `"DH"` or `"RSA"`, and `mode` is `"CBC"` or `"CFB"`. Both are chosen by the user who starts the handshake and fixed for the whole session (§7). `/message` must use the session's mode. Binary fields are base64-encoded in JSON. `from` is a Python keyword, so the Pydantic models declare it as `from_: str = Field(alias="from")`.

### Web GUI routes (same app, same port): Member 6

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| GET | `/` | — | the page | — |
| GET | `/ui/state?since=N` | — | `200 {cert, peers, sessions, last_id, events}`: events (`step`, `message`, `error`) with id > N. `?full=1` returns the whole history instead (first load) | — |
| POST | `/ui/send` | `{peer, text}` (encrypted with the session's mode) | `200 {status: "delivered"}` | 400 malformed · 409 no session · 501 not wired · 502 action failed |
| POST | `/ui/handshake` | `{peer, kex: "DH" \| "RSA", mode: "CBC" \| "CFB"}` | `200 {status: "established", kex, mode}` | 400 · 501 · 502 |
| POST | `/ui/renew` | — | `200 {status: "renewed"}` | 501 · 502 |

These routes are for the local user's browser, not for peers. A real deployment would bind them to loopback only. Here everything already runs on `localhost`.

### How the GUI stays live

`messaging/ui.py` holds a `UIHub` with the state the page shows. Its methods (`step`, `message`, `error`, `set_session`, `set_cert`, `set_peers`) update that state; steps, messages and errors also get a number in an event list. The page calls `GET /ui/state?since=<last number>` every second and receives the current state plus the new events. Before answering, the instance runs `Node.refresh()`: it reloads the peer list from the app server and renews its certificate if it has expired. There are no background threads; a page reload asks for `?full=1` and gets everything again.

---

## 6. Flow 1: Startup and Certificate Enrollment (Members 4 + 5)

```
 INSTANCE (alice)                LOCAL STORAGE              CA SERVER
 ────────────────                ─────────────              ─────────
                                                            [first run]
                                                            generate CA RSA keys
                                                            + self-signed root_ca.crt
 [root_ca.crt copied to config/ by the app server = trusted config]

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

The user who starts the handshake picks two things in the chat page:
- **Key exchange:** Diffie-Hellman or RSA.
- **Cipher:** AES-CBC or AES-CFB.

Both go in the `/handshake` request, and both sides store them in the session table together with the keys. The responder shows the same choice in its GUI (`hub.set_session(peer, True, kex, mode)`). Every signature covers `kex ‖ mode` as well as the key material, so a man in the middle can't downgrade the choice.

**What exactly is signed.** Each signature (and the RSA confirm) covers a *transcript*: a label, the initiator's and responder's identities, `kex`, `mode` and the key material. Every field is written as a 4-byte big-endian length followed by its bytes, so two different transcripts never encode to the same bytes (`messaging/handshake.py: transcript`). DH values are always 256 bytes (the size of the 2048-bit prime).

| Transcript | Signed by | Fields after the label |
|---|---|---|
| `DH-1` | initiator | initiator, responder, kex, mode, g^a |
| `DH-2` | responder | initiator, responder, kex, mode, g^a, g^b |
| `RSA-1` | initiator | initiator, responder, kex, mode, wrapped_key |
| `RSA-CONFIRM` | responder (HMAC with the new hmac_key, not a signature) | initiator, responder, kex, mode, wrapped_key |

Signing the identities means a signed request meant for bob is rejected by any other instance. Putting g^a in the responder's `DH-2` signature ties bob's answer to this one handshake, so an old answer cannot be replayed.

Both variants start the same way: fetch the peer's certificate from the CA and verify it. Certificates carry the **RSA** public key, which is what authenticates each side.

### 7a. Diffie-Hellman (signed)

Each side signs its DH value with its RSA private key. That blocks man-in-the-middle attacks and gives forward secrecy, because the DH values are thrown away after the handshake.

```
 ALICE :55552                        CA :55551                        BOB :55553
 ───────────                        ────────                        ─────────
 GET /certificate/bob ─────────────►
 ◄───────────────────────────── bob.crt
 verify: CA signature (root_ca.crt)
         dates valid, subject == "bob"
 extract bob_rsa_pub
 (any check fails → ABORT + GUI error toast)

 (a, g^a) = dh_generate_keypair()
 POST /handshake {from: alice, kex: DH, mode: CBC, dh_pub: g^a,
                  sig: rsa_sign(alice_key, DH-1: alice‖bob‖kex‖mode‖g^a)} ─────►
                                    ◄──────────── GET /certificate/alice
                                    alice.crt ───────────────────────────►
                                                     verify alice.crt → alice_rsa_pub
                                                     rsa_verify(alice_rsa_pub, DH-1 transcript, sig)
                                                     (b, g^b) = dh_generate_keypair()
                                                     secret = (g^a)^b
 ◄──────────────────────── 200 {from: bob, dh_pub: g^b,
                                sig: rsa_sign(bob_key, DH-2: alice‖bob‖kex‖mode‖g^a‖g^b)}
 rsa_verify(bob_rsa_pub, DH-2 transcript, sig)
 secret = (g^b)^a

 BOTH SIDES: derive_keys(secret) → aes_key, hmac_key
             stored in session table under the peer's id, with kex and mode
```

### 7b. RSA key transport

The initiator creates the session secret and sends it encrypted to the responder's certified RSA key. It is simpler than DH, but there is no forward secrecy: anyone who later steals bob's private key can decrypt a recorded handshake.

```
 ALICE :55552                                                        BOB :55553
 (bob.crt fetched and verified exactly as above → bob_rsa_pub)

 k = 32 random bytes
 wrapped = rsa_encrypt(bob_rsa_pub, k)
 POST /handshake {from: alice, kex: RSA, mode: CFB, wrapped_key: wrapped,
                  sig: rsa_sign(alice_key, RSA-1: alice‖bob‖kex‖mode‖wrapped)} ─►
                                                     fetch + verify alice.crt → alice_rsa_pub
                                                     rsa_verify(alice_rsa_pub, RSA-1 transcript, sig)
                                                     k = rsa_decrypt(bob_key, wrapped)
                                                     aes_key, hmac_key = derive_keys(k)
 ◄──────────────────── 200 {from: bob, confirm: hmac_sha256(hmac_key, RSA-CONFIRM transcript)}
 aes_key, hmac_key = derive_keys(k)
 check confirm (proves bob decrypted k; mismatch → abort)
```

The 32 random bytes come from the OS (`secrets.token_bytes`). That is a randomness source, not one of the algorithms that must be written from scratch.

**Known limitation of RSA key transport:** besides having no forward secrecy, the handshake has no contribution from bob, so someone who recorded a whole RSA handshake and the messages after it could replay them to bob; he would show the old messages again. DH does not have this problem because bob picks a fresh g^b each time. Use DH for anything that matters; RSA transport is offered because the project allows either.

Both GUIs show each step: cert fetched, each verification check, DH values or wrapped key, signature verified, and session keys derived.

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
                  ◄──────────────────── 200 delivered │   hub.message(alice, msg) ─► shown
                                                      │                             in chat
                                                      └─ mismatch / no session:
                  ◄──────────────────── 401 / 409
 error pop-up ◄── (on 409 or 401: session dropped, user runs the handshake again)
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
| CA unreachable while answering a handshake | Instance | `503`, the initiator shows the error |
| Message in a different mode than the session | Instance | `400` |
| Sender gets `401` for a message (keys differ) | Instance | session dropped on the sender, GUI asks for a new handshake |
| Own certificate expired | Instance | renewed on the next page poll, and before each handshake |
| Certificate revoked by the CA | CA, instance | peers get `410` (revoked) and abort; the user clicks Renew, which makes a new key (the CA refuses the revoked one with `403 key_revoked`) |

The exception classes live in `common/errors.py`. Raise them in `pki/` and `messaging/`, and map them to HTTP codes in the FastAPI apps.

---

## 12. Showing Crypto Steps in the GUI

ProjectDesc requires that **all cryptographic steps be shown in the GUI**: handshakes, key generation, and certificate activity.

- Any module calls `common.steps.emit(category, title, detail)` at each meaningful step. Categories are `KEYGEN`, `CERT`, `HANDSHAKE`, `ENCRYPT`, `DECRYPT`, `HMAC`, and `ERROR`.
- `messaging/main.py` calls `common.steps.subscribe(hub.step)` once. The page shows the events live in a scrolling "Crypto steps" panel with category filters. Use shortened hex for keys, IVs, and digests.
- Emit high-level steps, not per-round internals. Good examples: "RSA 2048-bit key pair generated (n = 0x…)", "CSR signed", "Cert signature OK", "DH g^a sent", "Session keys derived", "AES-CBC encrypt, IV = …", "HMAC OK".
- The CA has its own admin page instead (`http://127.0.0.1:55551/`). Its activity list shows CSR checks, signing, rejected requests, renewals and revocations; they also go to its console log.

---

## 13. Team Ownership

| Member | Owns | Folder |
|---|---|---|
| 1 | RSA + Diffie-Hellman (from scratch), key derivation | `rsa_dh/` |
| 2 | AES-128 with CBC + CFB, padding, test vectors | `aes/` |
| 3 | SHA-256 + HMAC, test vectors, compiles crypto docs | `sha256_hmac/` |
| 4 | CA server: root cert, CSR checks, signing, renewal, retrieval API | `ca/` (+ `common/x509_codec.py` with M5) |
| 5 | Instance initialization + PKI client: keygen, CSR, enroll/renew, storage, peer cert verification | `pki/` (+ `common/x509_codec.py` with M4) |
| 6 | App server (control panel, user directory, process management) + messaging server + networking: handshake, send/receive, errors, GUI | `launcher/`, `messaging/` |
| All | Shared helpers, end-to-end test | `common/`, `tests/` |

---

## 14. Setup and Running the Demo

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m launcher          # app server on :55550; starts the CA on :55551 and every registered user
```

1. Open **http://127.0.0.1:55550/** (the control panel).
2. Add users, for example `alice` then `bob`. Each one starts on the next port (55552, 55553, …).
3. Click **Open** on each user to get its chat GUI in a new tab.
4. Pick the peer, run the handshake, send a message, and watch it arrive decrypted on the other side, with every crypto step listed in the steps panel.

Users are remembered in `config/users.json` and restart with the app server. Child-process output goes to `data/logs/`. Stopping the app server (Ctrl+C) stops the CA and all users.

To run one piece by hand while debugging, use `python -m ca.server --port 55551` or `python -m messaging.main --id alice`. The user must already exist in the control panel. A service that you start yourself shows as "Online (external)" in the control panel.

Tests:

```bash
pytest                                  # everything
pytest aes/                             # one member's tests
pytest aes/tests/test_aes.py::test_name # a single test
```

**Failure demos for the presentation:** stop the CA from the control panel · wait for a short-lived cert to expire (renewed on the next poll) · revoke a user on the CA page (handshakes with it fail until it renews) · tamper with a cert file (signature fails) · edit ciphertext in transit (HMAC fails).

---

## 15. What the CA (Member 4) expects from the other members

Member 4's code is finished and tested with the team's real RSA and SHA-256. These are the exact things the CA relies on, so nobody needs to ask. Full CA description: `Docs/CA.md`.

### Member 1: `rsa_dh/rsa.py`

- `rsa_generate_keypair(bits)` returns `((n, e), (p, q, d))` with plain Python ints. The CA calls it once with `bits=2048`.
- `rsa_sign(priv, data)` signs `sha256(data)` with RSASSA-PKCS1-v1_5 and returns big-endian bytes as long as the modulus. The CA signs the certificate body (`tbs`, DER bytes) and instances sign CSR bodies the same way.
- `rsa_verify(pub, data, sig)` returns `True` or `False` and **never raises** for a wrong signature, wrong length or garbage. The CA answers 400 when it returns `False`.
- Both must accept `data` of any length (a certificate body is a few hundred bytes).

### Member 3: `sha256_hmac/sha256.py`

- `sha256(data: bytes) -> bytes` returns exactly 32 bytes. Member 1 calls it inside `rsa_sign` and `rsa_verify`; the CA never calls it directly.

### Member 5: `pki/` and `common/x509_codec.py`

**1. `build_csr(identity, rsa_pub, rsa_priv)`** in `common/x509_codec.py` (done). The contract is in its docstring and §4.1. The CSR must contain `CN=<identity>` and the RSA public key, signed with `rsa_sign`.

**2. Talk to the CA** (base URL from `config/<id>.json` `ca_url`; bodies are JSON and PEM goes in as a string):

| Situation | Call | Success | Map failures to |
|---|---|---|---|
| no certificate stored | `POST /enroll {"csr": "<PEM>", "token": "<enrollment_token>"}` | `201 {"certificate": "<PEM>"}` | 401 / 403 / 400: `EnrollmentError`; connection error: `CAUnavailableError` |
| stored certificate has expired | `POST /renew {"csr": "<PEM>", "token": "<enrollment_token>"}` | `200 {"certificate": "<PEM>"}` | same as above |
| need a peer's certificate | `GET /certificate/<peer_id>` | `200 {"certificate": "<PEM>"}` | 404 (unknown peer) and 410 (expired): `CertError`; connection error: `CAUnavailableError` |

Notes: `/enroll` answers 409 if the CA already has a certificate for you (use `/renew` once it has expired); `/renew` answers 409 if your certificate has not expired yet. The CA keeps only the latest certificate per identity and lets a renewal carry a new public key.

**3. Verify a peer certificate** in this order (any failure: raise `CertError`, abort):

1. Signature: `ca_pub = parse_certificate(root_ca_pem)["rsa_pub"]`, then `rsa_verify(ca_pub, cert["tbs"], cert["signature"])`. Also check `cert["issuer"]` equals the root's `subject` (`Project Root CA`).
2. Validity: `cert["not_before"] <= datetime.now(timezone.utc) < cert["not_after"]`. The codec returns timezone-aware UTC datetimes.
3. Identity: `cert["subject"] == peer_id`.
4. Return `cert["rsa_pub"]`.

Load `root_ca_pem` only from `config/root_ca.crt` (the hand-copied file), never from the network. `parse_certificate` and `parse_csr` raise `ValueError` on garbage; turn that into `CertError`.

**4. Certificates live 300 s** (`cert_validity_seconds` in `config/ca.json`), so check expiry before every use and renew when it has passed.

### Member 6: `messaging/`

- Never talk to the CA directly. Call `pki.verify.fetch_and_verify(identity, peer_id)` before every handshake (both sides do); it re-fetches, so a certificate that expired is caught.
- Start order is handled by the app server (`python -m launcher`): it starts the CA, copies `data/ca/root_ca.crt` to `config/root_ca.crt`, then starts the instances.

### Everyone

- Keep your tests inside your own `tests/` folder. The CA tests now run on the real RSA and SHA-256; only the CA's own key comes from a small cached pool of real 1024-bit keys to keep them fast.
- The CA runs as its own process without a GUI, so it logs its steps (CSR checked, certificate signed, renewal) to its console, which the app server saves to `data/logs/ca.log`, instead of calling `common.steps.emit`.
