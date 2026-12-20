# Discussion Guide: everything about the project

A study sheet for the oral discussion. Read §1–§3 for the big picture, §4–§7 for the details, §8 for every key length, and §11 for likely questions.

---

## 1. The project in a few sentences

An **end-to-end encrypted messaging app with a small PKI**, written in Python.

- A **Certificate Authority (CA)** signs an X.509 certificate for each user's RSA public key.
- Before two users talk, each one **fetches and checks the other's certificate**.
- They run an **authenticated key exchange**: either signed Diffie-Hellman or RSA key transport.
- That gives them two **session keys**: an AES-128 key and an HMAC key.
- Every message is **encrypted with AES (CBC or CFB) and then MACed with HMAC-SHA256**.

All the core crypto is written **from scratch**: RSA, DH, AES, SHA-256 and HMAC. The only library touching crypto data is `asn1crypto`, which only encodes and parses the certificate format (DER). Every crypto step is shown live in the GUI.

**Stack:** FastAPI + Uvicorn (HTTP servers), httpx (HTTP client), Pydantic (request validation), vanilla HTML/CSS/JS (no build step).

---

## 2. What runs where (processes and ports)

```
python -m launcher
 ├── App server / control panel   :55550   launcher/   (also the user directory GET /api/users)
 ├── CA server (child process)    :55551   ca/         (python -m ca.server --port 55551)
 └── One instance per user        :55552+  messaging/  (python -m messaging.main --id <name>)
```

- These are **separate OS processes**. The launcher starts them with `subprocess` (`launcher/processes.py`) and sends their output to `data/logs/`.
- Every URL uses `127.0.0.1`, not `localhost`. On macOS, `localhost:5000` is taken by AirPlay, which returned 403, so we avoid the name entirely.
- **Adding a user** in the control panel (`launcher/registry.add_user`) does four things:
  1. Picks the next free port.
  2. Writes `config/<name>.json`.
  3. Generates a random **enrollment token** and stores it in `config/enrollment_tokens.json`, where the CA reads it. The launcher rebuilds this file from the users' configs at every start.
  4. Registers the user in `config/users.json` and starts the instance.
- **Peer discovery:** each instance reads `GET http://127.0.0.1:55550/api/users` (name to URL) every time its page polls. There is no static peer list.

### No threads, no async, no push (a team decision)
Every page **polls** its own server:

| Page | Poll | Interval |
|---|---|---|
| Instance chat | `GET /ui/state?since=N` | 1 s |
| Control panel | `GET /api/status` | periodic |
| CA admin | `/admin/api/overview` and `/admin/api/activity` | 3 s and 2 s |

Periodic work happens **inside those polls**. For example, `Node.refresh()` updates the peer list and renews the certificate if needed. This keeps the code simple, with no locks and no race conditions to explain.

---

## 3. Where everything is stored

| What | Where | Notes |
|---|---|---|
| CA private key | `data/ca/ca.key` | JSON with hex `p, q, d, e`, file mode 0600 |
| CA root certificate (self-signed) | `data/ca/root_ca.crt` | `CA:TRUE` basic constraint, serial 1 |
| Issued user certificates | `data/ca/issued/<name>.crt` | one current certificate per identity |
| Revoked certificates | `data/ca/revoked/<name>-<serial>.crt` plus `data/ca/revoked.json` | the list records the key id = SHA-256 of the modulus |
| CA settings | `config/ca.json` | port, `cert_validity_seconds: 300` |
| Enrollment tokens | `config/enrollment_tokens.json` | `{name: token}`, generated, gitignored |
| Launcher ports | `config/launcher.json` | 55550 / 55551 / 55552 |
| User registry | `config/users.json` | generated, gitignored |
| Per-user config | `config/<name>.json` | identity, port, ca_url, token, root_ca_cert path, directory_url, rsa_bits |
| Root certificate copy for instances | `config/root_ca.crt` | **copied locally** by the launcher, never sent over the network |
| User private key | `data/<name>/<name>.key` | JSON with hex e, p, q, d, mode 0600, **never leaves this folder** |
| User certificate | `data/<name>/<name>.crt` | PEM |
| Logs | `data/logs/ca.log`, `user-<name>.log` | |
| **Session keys** | **RAM only** (`messaging/session.py` SessionTable) | lost on restart, which means you handshake again |
| Chat history and GUI events | RAM only (`messaging/ui.py` UIHub) | |

Only `config/launcher.json` and `config/ca.json` are committed to git. Everything in `data/` is gitignored.

**Why is the root copied locally?** It is the **trust anchor**. If an instance downloaded it from the network, an attacker in the middle could substitute their own root and then forge every certificate. A local copy is a stand-in for "installed out of band", the way browsers ship root certificates.

---

## 4. Codebase map (one folder per team member)

### `rsa_dh/` (Member 1): RSA, DH, KDF
- `primes.py`: `mod_exp` (square-and-multiply), `is_probable_prime` (Miller-Rabin, 40 rounds), `generate_prime(bits)`, `mod_inverse` (extended Euclid).
- `rsa.py`:
  - `rsa_generate_keypair(bits=2048)`: e = 65537, two primes, d = e⁻¹ mod φ(n). Returns `((n,e),(p,q,d))`.
  - `rsa_encrypt` / `rsa_decrypt`: **RSAES-OAEP** with SHA-256 and MGF1 (RFC 8017). Used to wrap the session secret.
  - `rsa_sign` / `rsa_verify`: **RSASSA-PKCS1-v1_5** with the SHA-256 DigestInfo. Used for CSRs, certificates and handshakes.
  - Comparisons use constant time (`compare_digest`).
- `dh.py`: **RFC 3526 group 14**, a 2048-bit safe prime p with g = 2.
  - The private exponent is random in [2, q), where q = (p−1)/2.
  - `dh_shared_secret` rejects a bad peer value: it must lie in [2, p−2] and satisfy `y^q mod p = 1` (it is in the prime-order subgroup).
  - The secret is a fixed 256 bytes.
- `kdf.py`: `derive_keys(secret)` is **HKDF-SHA256**.
  - Extract: `PRK = HMAC(0³², secret)`.
  - Expand: two blocks with info `"CryptoProject session keys v1"`, giving 48 bytes.
  - Bytes 0–15 are the **AES key** and bytes 16–47 the **HMAC key**.

### `aes/` (Member 2): AES-128
- `aes_core.py`: S-box, `xtime`/`gmul` (GF(2⁸) multiply), `expand_key` (11 round keys), `encrypt_block` / `decrypt_block` (10 rounds of SubBytes, ShiftRows, MixColumns, AddRoundKey, with no MixColumns in the last round).
- `padding.py`: PKCS#7 pad and unpad. Unpad checks that every pad byte is correct.
- `modes.py`:
  - **CBC**: `C_i = E(P_i ⊕ C_{i−1})`, with C₀ = IV. Needs padding.
  - **CFB-128**: `C_i = P_i ⊕ E(C_{i−1})`. No padding, so the ciphertext is as long as the plaintext. Decryption also uses the AES *encrypt* direction.
  - Each message gets a random 16-byte IV (`secrets.token_bytes`).

### `sha256_hmac/` (Member 3)
- `sha256.py`: FIPS 180-4.
  - `pad` appends 0x80, then zeros, then the 64-bit length.
  - Each 64-byte block is expanded into a 64-word schedule, then 64 compression rounds run with the K constants. The output is 8 words, 32 bytes.
- `hmac_sha256.py`: `H((K⊕opad) ‖ H((K⊕ipad) ‖ m))`. Keys longer than 64 bytes are hashed first. `hmac_equal` compares in constant time.

### `common/`: shared helpers
- `encoding.py`: `b64e`, strict `b64d`, `int_to_bytes`, `bytes_to_int`.
- `errors.py`: `CertError`, `CAUnavailableError`, `EnrollmentError`, `HandshakeError`, `PeerUnavailableError`, `IntegrityError`.
- `steps.py`: `emit(category, title, detail)` sends each crypto step to subscribers. The instance subscribes `hub.step`, so steps appear in the GUI. Categories: KEYGEN, CERT, HANDSHAKE, ENCRYPT, DECRYPT, HMAC, ERROR.
- `x509_codec.py`: the only place asn1crypto is used. It **only builds and parses bytes**; signing is always our own `rsa_sign`.
  - `build_csr` builds CertificationRequestInfo and signs its DER with `rsa_sign`.
  - `parse_csr`.
  - `build_tbs_certificate` builds the to-be-signed body: subject, issuer, serial, validity, key, and basic constraints `CA:TRUE` or `CA:FALSE`.
  - `assemble_certificate(tbs, signature)` and `parse_certificate`.

### `ca/` (Member 4): Certificate Authority
- `config.py`: `CAConfig` (port, validity, tokens, key bits, root subject).
- `core.py`: `CertificateAuthority`.
  - `load_or_create`: the first run generates the CA key and the self-signed root.
  - `_check_request`: the security gate, in this order:
    1. Parse the CSR (400).
    2. The token is known (401). Tokens are compared in constant time.
    3. The token belongs to that identity (403).
    4. The CSR signature verifies, which proves the requester owns the private key (400).
    5. The key is not revoked (403 `key_revoked`).
  - `issue_certificate` (enroll, 409 if one already exists), `renew_certificate` (only if the current one has expired, otherwise 409; 404 if there was never one), `get_certificate` (404 unknown, 410 expired or revoked).
  - Admin functions: `revoke(identity, reason)`, `reissue(identity)` (the admin "Renew"), `describe`, `overview`, and the `activity` log.
  - Serial numbers are random 63-bit values.
- `store.py`: read, write and list `data/ca/issued/`.
- `server.py`: the FastAPI app.
  - Public: `POST /enroll`, `POST /renew`, `GET /certificate/{id}`, `GET /health`.
  - Admin page at `/`. Admin API: `/admin/api/overview`, `/activity`, `/certificates/{id}/renew`, `/certificates/{id}/revoke`, `/certificates/{id}.crt`.
- `static/`: the admin page. It shows the certificate table (Details, Renew, Download, Revoke), the revoke modal with a reason, the revocation list and the activity log.

### `pki/` (Member 5): certificate lifecycle on the instance
- `config.py`: `load_config(identity)` reads `config/<name>.json` and normalises URLs.
- `storage.py`: paths in `data/<name>/` and load/save for the key and certificate (key mode 0600).
- `ca_client.py`: `enroll`, `renew`, `get_certificate` over httpx. Each returns `(status, json)`; a connection failure raises `CAUnavailableError`.
- `verify.py`:
  - `load_root` checks that the root is self-signed.
  - `verify_certificate(pem, subject, root)` checks **in the required order: (1) CA signature, (2) validity dates, (3) subject = expected peer**.
  - `fetch_and_verify(identity, peer)`: GET the certificate from the CA, verify it, return the peer's public key.
  - `_now` is the current time (UTC).
- `enrollment.py`:
  - `ensure_certificate`: load or create the key; if the local certificate is missing or expired, enroll or renew. It also handles a revoked key (generates a new key, then enrolls), a lost key (enrolls again), and a 409 (uses the CA's copy if it carries our key).
  - `renew_now` is the user's "Renew" button.

### `messaging/` and `launcher/` (Member 6): the app
- `main.py`: builds `UIHub` and `Node`, wires callbacks, runs `node.refresh()` once, then starts uvicorn.
- `node.py` (`Node`): the glue between modules.
  - `check_certificate` / `renew` / `refresh` (refresh means peers plus certificate upkeep).
  - `verify_peer` (calls `fetch_and_verify`).
  - `start_handshake` (first makes sure its own certificate is valid).
  - `send` (on 409 or 401 it drops the session and tells the user to handshake again).
  - `handle_handshake` and `handle_message` for incoming requests.
- `handshake.py`: `transcript()` (length-prefixed encoding), `initiate()`, `respond()`, and `key_check()`, a 4-byte fingerprint of the keys that both GUIs show so you can compare.
- `messages.py`: `seal` (encrypt then MAC) and `open_message` (check the MAC, then decrypt).
- `session.py`: `Session` (peer, kex, mode, aes_key, hmac_key, initiator) and `SessionTable`, a plain dict.
- `schemas.py`: Pydantic models for `/handshake` and `/message`. Unknown fields are rejected, identity names must match a pattern, and the key material must match the chosen kex.
- `client.py`: `post_handshake` and `post_message` to the peer over httpx.
- `server.py`: peer API `/health`, `/handshake`, `/message`, plus a `RequestValidationError` handler that returns **400** (FastAPI's default is 422).
- `ui.py` (`UIHub`): page state plus a numbered event list (steps, messages, errors, capped at 500).
  - Routes: `GET /ui/state?since=N`, `POST /ui/send`, `/ui/handshake`, `/ui/renew`.
- `static/app.js`: polls every second; full snapshot on first load, then only new events.
- `launcher/`:
  - `app.py`: control panel, `/api/users`, `/api/status`, add, remove, start and stop. `sync_root_cert` copies the root file.
  - `registry.py`: users, ports and tokens; `reset()` deletes everything generated at run time.
  - `processes.py`: starts and stops child processes.

---

## 5. The flows (step by step)

### 5.1 Start-up and enrollment
1. The launcher starts the CA. On its first run the CA generates an RSA key pair and a **self-signed root certificate**, then saves `ca.key` and `root_ca.crt`. The launcher copies the root to `config/root_ca.crt`.
2. The user instance starts and runs `ensure_certificate`:
   - Load `data/<name>/<name>.key`, or generate a new RSA key pair (shown as KEYGEN in the GUI).
   - Build a **CSR**: identity plus public key, **signed with the user's own private key**, which proves possession.
   - `POST /enroll {csr, token}`. The CA checks the token, the identity and the CSR signature, then signs a certificate valid for **300 s**. It returns 201.
   - The instance **verifies its own new certificate against the local root** and saves it.
3. Renewal: on every page poll (`Node.refresh`) and before each handshake, if the certificate has expired the instance calls `POST /renew` with a fresh CSR and gets a new certificate.

### 5.2 Peer certificate check (before every handshake, on both sides)
`GET /certificate/<peer>` from the CA, then:
1. The **signature** verifies with the root's public key: `rsa_verify(root_pub, tbs, sig)`, and the issuer matches the root.
2. **Dates**: `not_before ≤ now < not_after`.
3. **Subject** equals the peer we wanted to talk to.

If any check fails, the handshake aborts. A 410 from the CA means "revoked" or "expired"; a 404 means the peer never enrolled.

### 5.3 Handshake: the initiator picks `kex` (DH or RSA) and `mode` (CBC or CFB)

**Transcript format.** Each signed or MACed blob is `label ‖ (4-byte length ‖ field)…`. With length prefixes, two different field lists can never encode to the same bytes, so fields cannot be shifted to forge a match. `ids = (initiator, responder, kex, mode)`.

**Signed Diffie-Hellman (`kex = DH`)**
```
Alice                                                     Bob
verify Bob's cert                                          
a random, g^a
sig_A = Sign_A("DH-1", ids, g^a)
 ── POST /handshake {from, kex, mode, dh_pub=g^a, sig_A} ──▶
                                          verify Alice's cert
                                          Verify_A(sig_A)  ✔
                                          b random, g^b; check g^a; s = g^ab
                                          sig_B = Sign_B("DH-2", ids, g^a, g^b)
 ◀──────────── {from, dh_pub=g^b, sig_B} ──────────────────
Verify_B(sig_B) ✔, check g^b, s = g^ab
both: (aes_key, hmac_key) = HKDF(s)
```
- **Authentication:** each side signs its DH value with its certified RSA key, which stops a man in the middle.
- **Forward secrecy:** a and b are thrown away after the handshake, so stealing an RSA key later does not reveal old sessions.
- Bob's signature also covers g^a. That binds his reply to Alice's message, so it cannot be replayed.

**RSA key transport (`kex = RSA`)**
```
Alice                                                     Bob
verify Bob's cert
secret = 32 random bytes
wrapped = RSA-OAEP-Encrypt(Bob_pub, secret)
sig_A = Sign_A("RSA-1", ids, wrapped)
 ── POST /handshake {from, kex, mode, wrapped_key, sig_A} ─▶
                                          verify Alice's cert, Verify_A(sig_A) ✔
                                          secret = RSA-OAEP-Decrypt(Bob_priv, wrapped)
                                          keys = HKDF(secret)
                                          confirm = HMAC(hmac_key, "RSA-CONFIRM", ids, wrapped)
 ◀──────────── {from, confirm} ────────────────────────────
keys = HKDF(secret); check confirm == own HMAC (constant time) ✔
```
- Only Bob can decrypt the secret, and Alice's signature proves who sent it.
- The confirm value proves Bob actually derived the same keys.
- **No forward secrecy:** if Bob's private key leaks later, recorded sessions can be decrypted. That is the main DH-versus-RSA comparison point.

**Why does every signature cover `kex‖mode`?** It prevents a **downgrade attack**: an attacker cannot change the initiator's choice (for example from DH to RSA, or CBC to CFB) without breaking the signature.

After the handshake both sides call `hub.set_session(peer, True, kex, mode)`, and both GUIs show the same **key check value**, the first 4 bytes of SHA-256 over the keys.

### 5.4 Sending a message (encrypt-then-MAC)
```
seal:  iv, ct = AES-128-{CBC|CFB}(aes_key, plaintext, random IV)
       tag    = HMAC-SHA256(hmac_key, iv ‖ ct)
       POST /message {from, mode, iv, ciphertext, hmac}       (binary values in base64)
open:  no session        → 409
       mode ≠ session's  → 400
       recompute tag; hmac_equal fails → 401 (decrypt is NEVER attempted)
       decrypt (CBC: also check padding) → plaintext shown in the GUI
```
- **Why MAC first and check it before decrypting?** Tampered ciphertext is rejected before it reaches the decryption code. This blocks padding-oracle attacks on CBC and bit-flipping on CFB. Encryption alone gives confidentiality but not integrity.
- **Why a fresh random IV?** The same message encrypts differently each time, and CBC/CFB are only secure with an unpredictable IV.
- If the sender gets a **409 or 401** (the peer restarted and lost its keys, or the keys mismatch), it drops its session and asks the user to **handshake again**. There is no silent automatic retry.

### 5.5 Revoke and renew (CA admin page)
- **Revoke:**
  - The CA moves the certificate to `data/ca/revoked/` and adds it to `revoked.json` along with the **key id** (SHA-256 of the modulus).
  - Effects: `GET /certificate/<name>` answers **410 "revoked"**, so peers' handshakes fail. Enroll or renew **with the same key** answers **403 `key_revoked`**.
  - Recovery: the user clicks **Renew**. The instance sees the refusal, **generates a new key pair** (`rotate_key`) and enrolls again with its token.
- **Admin Renew** (`reissue`): the CA signs a new certificate for the **same key**. The instance picks it up when its local copy expires: `/renew` returns 409, then it uses the CA's copy because that copy carries its key.
- **Short lifetime (300 s)** shows renewal working and limits how long a stolen certificate stays useful.

### 5.6 Reset everything (control panel)
The **Reset everything** button (`POST /api/reset {confirm: "reset"}`) stops the CA and all users, then deletes `data/` (every key, certificate and log), all user configs, `users.json`, `enrollment_tokens.json` and `config/root_ca.crt`. It then starts a CA with a brand-new key. It refuses with 409 if a service was started by hand, because that process would keep its old keys in memory.

---

## 6. HTTP APIs and status codes

### CA (:55551)
| Route | Success | Errors |
|---|---|---|
| `POST /enroll {csr, token}` | 201 cert | 400 malformed or bad CSR signature · 401 unknown token · 403 token is for another identity or `key_revoked` · 409 already enrolled |
| `POST /renew {csr, token}` | 200 cert | same as enroll · 404 never enrolled · 409 current certificate is still valid |
| `GET /certificate/{id}` | 200 cert | 404 unknown · 410 expired or revoked (`reason` field) |
| `GET /health` | 200 | |
| `/` and `/admin/api/*` | admin page and its API | |

### Instance (:55552+)
| Route | Purpose | Errors |
|---|---|---|
| `POST /handshake` | peer to peer | 400 malformed · 401 certificate or signature check failed · 503 CA unreachable |
| `POST /message` | peer to peer | 400 malformed or wrong mode · 401 HMAC mismatch · 409 no session |
| `GET /health` | | |
| `/`, `/ui/state`, `/ui/send`, `/ui/handshake`, `/ui/renew` | own GUI | a failed action returns 502 and shows an error in the GUI |

### Launcher (:55550)
`/`, `GET /api/users` (directory), `GET /api/status`, user add, remove, start and stop, CA start and stop, and `POST /api/reset`.

Details: invalid JSON returns **400**, not 422 (custom handler). The JSON field `from` is a Python keyword, so the models use `from_ = Field(alias="from")`. Binary data travels as base64.

---

## 7. Security properties (and honest limits)

| Property | How it is achieved |
|---|---|
| Confidentiality | AES-128 CBC/CFB with session keys only the two peers know |
| Integrity and authenticity of messages | HMAC-SHA256 over iv‖ct, checked in constant time before decryption |
| Peer authentication | CA-signed certificates and RSA signatures on the handshake |
| MITM protection | signed DH values / signed wrapped secret, and certificates checked against a locally installed root |
| Downgrade protection | kex‖mode inside every signature |
| Forward secrecy | yes for DH (ephemeral exponents), no for RSA transport |
| Possession proof at enrollment | the CSR is self-signed with the private key |
| Enrollment authorisation | one-time-style token per identity; the token must match the CSR identity |
| Key separation | HKDF gives separate AES and HMAC keys |
| Side channels | constant-time compares for tags, tokens and signatures |

**Limits, which are fine to admit:**
- No replay protection inside a session (no message counters or sequence numbers). An attacker could re-send a captured message.
- Revocation is checked by asking the CA live; there is no CRL or OCSP format.
- The tokens are stored in plaintext in `config/enrollment_tokens.json`.
- Everything runs over plain HTTP on localhost; our own crypto provides the security, not TLS.
- From-scratch Python crypto is not constant-time at the arithmetic level. It is educational and not production-grade.
- Session keys and history live in RAM only.

---

## 8. Key lengths and sizes (everything in one table)

| Item | Length | Where / why |
|---|---|---|
| **RSA modulus n**, users | **2048 bits** (256 bytes) | default `rsa_bits` in `pki/config.py` |
| **RSA modulus n**, CA | **2048 bits** | `key_bits` in `ca/config.py` |
| RSA primes p, q | 1024 bits each | half the modulus; Miller-Rabin, 40 rounds |
| RSA public exponent e | 65537 (17 bits) | standard value, fast to verify |
| RSA private exponent d | up to 2048 bits | d = e⁻¹ mod φ(n) |
| RSA signature (PKCS#1 v1.5) | 256 bytes | same size as the modulus; signs a SHA-256 hash (32 bytes) plus 19-byte DigestInfo |
| RSA-OAEP ciphertext | 256 bytes | the wrapped session secret |
| RSA-OAEP max plaintext | 190 bytes | 256 − 2·32 − 2; we only wrap 32 bytes |
| OAEP seed | 32 bytes | random, SHA-256 output size |
| **DH prime p** | **2048 bits** | RFC 3526 group 14 (safe prime) |
| DH generator g | 2 | |
| DH subgroup order q | 2047 bits | q = (p − 1)/2 |
| DH private exponent a, b | up to 2047 bits | random in [2, q) |
| DH public value g^a, g^b | 256 bytes | fixed length when sent and signed |
| DH shared secret g^ab | 256 bytes | fed into HKDF |
| RSA-transport session secret | 32 bytes (256 bits) | `secrets.token_bytes(32)` |
| HKDF output | 48 bytes | split into the AES and HMAC keys |
| **AES key** | **128 bits** (16 bytes) | AES-128 |
| AES block size | 128 bits (16 bytes) | |
| AES rounds / round keys | 10 rounds, 11 round keys = 176 bytes | key expansion |
| **AES IV** | **128 bits** (16 bytes) | fresh and random for every message |
| PKCS#7 padding (CBC only) | 1 to 16 bytes | CFB uses no padding |
| CBC ciphertext | plaintext rounded up to the next multiple of 16 | always at least one pad byte |
| CFB ciphertext | same length as the plaintext | |
| **HMAC key** | **256 bits** (32 bytes) | from HKDF |
| **HMAC tag** | **256 bits** (32 bytes) | HMAC-SHA256 output |
| HMAC inner block (ipad/opad) | 64 bytes | SHA-256 block size |
| **SHA-256 output** | **256 bits** (32 bytes) | |
| SHA-256 block / length field | 512 bits / 64 bits | 64 rounds per block |
| Certificate serial number | 63 bits (random) | root certificate is serial 1 |
| User certificate lifetime | 300 seconds | `cert_validity_seconds` in `config/ca.json` |
| Root certificate lifetime | 3650 days | `root_validity_days` |
| Enrollment token | 16 random bytes = 22 base64url characters | `secrets.token_urlsafe(16)` |
| Key check value | 4 bytes (8 hex digits) | first 4 bytes of SHA-256("key-check" ‖ keys) |
| Revoked key id | 32 bytes | SHA-256 of the RSA modulus |
| Transcript length prefix | 4 bytes per field | big-endian length before each field |

**Security level in one sentence:** 2048-bit RSA and 2048-bit DH give about 112 bits of security; AES-128 gives 128 bits; SHA-256 and HMAC-SHA256 give 128 bits or more. So the public-key parts are the weakest link, which is the normal trade-off at these sizes.

---

## 9. How to run

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m launcher           # open http://127.0.0.1:55550/
```

---

## 10. Live demo script

1. `python -m launcher`, open :55550, add users `alice` and `bob`.
2. Open both instance pages. Show the **KEYGEN** and **CERT** steps (enrollment and verification).
3. Open the CA page (:55551) and show the two issued certificates.
4. In Alice's page: handshake with Bob using **DH + CBC**. Point at the steps (certificate checks, signed g^a and g^b, HKDF) and the **same key check value** on both pages.
5. Send messages. Point at the ENCRYPT step (IV, ciphertext length), the HMAC step, then DECRYPT on Bob's side.
6. Repeat with **RSA + CFB**.
7. CA page: **Revoke** Bob, then try a handshake. It fails with "certificate was revoked". Bob clicks **Renew**: a new key is generated, Bob enrolls again, and the handshake works.
8. Wait 5 minutes, or point out that certificates last 300 s: renewal happens automatically on the polls.

---

## 11. Likely questions with short answers

1. **Why both DH and RSA?** It is a requirement, and they differ: DH gives forward secrecy, RSA transport is simpler but a leaked private key exposes past sessions.
2. **Why sign the DH values?** Plain DH is unauthenticated, so a man in the middle could run two separate DH exchanges, one with each side. The signatures tie the values to the certified identities.
3. **Why encrypt-then-MAC, not MAC-then-encrypt?** It is provably secure, and it lets us reject forged ciphertext *before* decrypting, so there is no padding oracle.
4. **Why two keys instead of one?** Using the same key for two algorithms is bad practice. HKDF derives independent AES and HMAC keys from one secret.
5. **Why HKDF instead of using the DH secret directly?** g^ab is not uniformly random and is 256 bytes long. HKDF turns it into uniform keys of the right size.
6. **CBC vs CFB?** CBC needs padding (PKCS#7) and decrypts with AES-decrypt. CFB is a stream-like mode: no padding, ciphertext the same length as the plaintext, and only AES-encrypt is used both ways. Both need a fresh IV.
7. **What does PKCS#7 do?** It adds N bytes of value N, from 1 to 16, so the length becomes a multiple of 16. A full block is added when the data already fits.
8. **What are OAEP and PKCS#1 v1.5 for?** Textbook RSA is deterministic and malleable. OAEP adds randomness and structure for encryption. PKCS#1 v1.5 signature padding fixes the format of the signed hash (DigestInfo).
9. **How are primes generated?** Random odd numbers of the right bit length, checked with Miller-Rabin (40 rounds), which gives a negligible error probability.
10. **What is in a certificate?** Subject, issuer, serial number, validity (not_before, not_after), the RSA public key, extensions (basic constraints CA:TRUE or FALSE, key usage), and the CA's signature over the DER "TBS" bytes.
11. **Did you use a crypto library?** No. asn1crypto only converts structures to and from DER bytes. Every hash, signature, cipher and MAC is our own code.
12. **What if the CA is down?** Existing sessions keep working, because messages don't involve the CA. New handshakes fail with 503 "CA unavailable", since we can't verify the peer.
13. **What if a peer restarts?** Its session keys are gone, so our next message gets 409. We drop our session and the user handshakes again.
14. **How is the order of certificate checks enforced?** `pki/verify.verify_certificate`: signature, then dates, then subject. Each check emits a step and raises `CertError` on failure.
15. **How does the CA know a CSR really belongs to "alice"?** The token proves authorisation for "alice", and the CSR signature proves the requester holds the private key for the public key in the CSR.
16. **Why can't a revoked user just renew?** The CA remembers the revoked key's id and refuses it with 403 `key_revoked`. The user must generate a new key pair.
17. **Why poll instead of WebSockets or threads?** It is simpler and deterministic, and there is no shared-state locking. Updates arrive within one second, which is enough for a demo. This was a team decision.
18. **Where are private keys?** In `data/<name>/<name>.key` with mode 0600. They never leave that folder; only public keys and signatures are sent.
19. **What is the key check value?** The first 4 bytes of SHA-256("key-check" ‖ keys). Both sides show it so a human can confirm they derived the same keys without revealing them.
20. **What does constant-time comparison protect against?** Timing attacks. With `==`, the response time reveals how many leading bytes of a forged tag were right.
21. **What would you improve?** Message sequence numbers (replay protection), a proper CRL or OCSP, TLS for transport, persistent encrypted history, and hardened constant-time arithmetic.

---

## 12. Who owns what

| Member | Folder | Responsibility |
|---|---|---|
| M1 | `rsa_dh/` | primes, RSA (OAEP, signatures), DH, HKDF |
| M2 | `aes/` | AES-128 core, PKCS#7, CBC, CFB |
| M3 | `sha256_hmac/` | SHA-256, HMAC, constant-time compare |
| M4 | `ca/` | CA server, issuing, renew, revoke, admin page |
| M5 | `pki/` | instance-side enroll, renew, verify, storage |
| M6 | `messaging/`, `launcher/` | handshakes, messages, GUI, process launcher |

For more depth: [Architecture.md](Architecture.md), [Crypto.md](Crypto.md), [CA.md](CA.md), [PKI.md](PKI.md), [Usage.md](Usage.md), [Explainer.md](Explainer.md).
