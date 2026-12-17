# The project in one page

An end-to-end encrypted chat between instances on one machine. A small Certificate Authority (CA) vouches for who owns which public key. RSA, Diffie-Hellman, AES-128, SHA-256 and HMAC are written from scratch; a library (`asn1crypto`) is used only to encode and parse X.509 certificates.

## 1. The pieces

| Port | Process | Code | What it does |
|---|---|---|---|
| 55550 | App server (control panel) | `launcher/` | Starts everything, adds and removes users, keeps the user list |
| 55551 | Certificate Authority | `ca/` | Signs certificates, hands them out, renews and revokes; admin page at `/` |
| 55552+ | One instance per user | `messaging/` + `pki/` | Chat page, keys, certificate, handshakes, encrypted messages |

Start it with `.venv/bin/python -m launcher` and open http://127.0.0.1:55550/. Every page polls its own server every second or so. There are no background threads.

## 2. Where data lives

| File | Content | Leaves the machine? |
|---|---|---|
| `data/ca/ca.key` | CA private key (mode 0600) | never |
| `data/ca/root_ca.crt` | Self-signed root certificate | copied **as a file** to `config/root_ca.crt` |
| `data/ca/issued/<user>.crt` | Current certificate of each user | yes, served by `GET /certificate/<user>` |
| `data/ca/revoked.json`, `data/ca/revoked/` | Revocation list and revoked certificates | shown on the CA page |
| `data/<user>/<user>.key` | User's RSA private key (mode 0600) | **never** |
| `data/<user>/<user>.crt` | User's own certificate | it is public |
| `config/<user>.json` | Port, CA address, enrollment token | no |
| `config/ca.json` | Certificate lifetime | no |
| `config/enrollment_tokens.json` | Enrollment token of each user on this machine (not in git) | no |
| Session keys | In memory only, per peer | never; gone after a restart |

## 3. The crypto, and where each piece is used

| Algorithm | File | Used for |
|---|---|---|
| **SHA-256** | `sha256_hmac/sha256.py` | Hash inside every signature, certificate fingerprints, OAEP and HKDF |
| **HMAC-SHA256** | `sha256_hmac/hmac_sha256.py` | Message integrity tag; RSA key confirmation; HKDF |
| **RSA-2048** | `rsa_dh/rsa.py`, `primes.py` | Signatures (PKCS#1 v1.5): CA signs certificates, users sign CSRs and handshakes. Encryption (OAEP): wraps the session secret in RSA mode |
| **Diffie-Hellman** | `rsa_dh/dh.py` | Fresh shared secret per handshake (2048-bit RFC 3526 group) |
| **HKDF** | `rsa_dh/kdf.py` | Turns the shared secret into a 16-byte AES key + a 32-byte HMAC key |
| **AES-128 CBC / CFB** | `aes/` | Encrypts the chat messages; CBC uses PKCS#7 padding, CFB needs none |

How each one works in short:
- **RSA:** pick two large primes p and q (Miller-Rabin test, 40 rounds); n = p·q, e = 65537, d = e⁻¹ mod (p−1)(q−1). Sign: `s = pad(SHA-256(data))^d mod n`. Verify: `s^e mod n` must equal the padded hash. Encrypt: `c = OAEP(m)^e mod n`.
- **Diffie-Hellman:** each side picks a secret a, sends gᵃ mod p; both compute gᵃᵇ mod p. An eavesdropper sees gᵃ and gᵇ but cannot get gᵃᵇ. On its own DH does not prove who you talk to, so each side **signs** its value with RSA.
- **AES-128:** 10 rounds of SubBytes, ShiftRows, MixColumns and AddRoundKey on a 16-byte block. **CBC** XORs each block with the previous ciphertext block; **CFB** encrypts the previous ciphertext block and XORs the result with the plaintext, which makes AES a stream cipher. Both start from a random 16-byte IV.
- **SHA-256:** pad the message, then mix it 64 bytes at a time into eight 32-bit words over 64 rounds. **HMAC** = SHA-256((K⊕opad) ‖ SHA-256((K⊕ipad) ‖ message)).

Details and test vectors: [Crypto.md](Crypto.md).

## 4. The flows

### A. A user starts and gets a certificate
```
alice: no key?  → generate RSA-2048 key pair → save data/alice/alice.key
       no cert? → build CSR (CN=alice + public key), sign it with alice's key
                → POST /enroll {csr, token} ──► CA checks: CSR parses, token known,
                                                token belongs to "alice", CSR signature OK
                ◄── certificate (signed by the CA)
       check it (CA signature, dates, name, our key) → save data/alice/alice.crt
```
Certificates last 5 minutes on purpose. When one expires, the next page poll sends `POST /renew` with a new CSR.

### B. Alice starts a handshake with Bob (she picks DH or RSA, and CBC or CFB)
```
1. alice → CA: GET /certificate/bob, then check in this order:
      CA signature (with config/root_ca.crt) → validity dates → subject == "bob"
      any failure → abort
2a. DH:  alice sends g^a + RSA signature over (alice, bob, DH, mode, g^a)
         bob fetches and checks alice's certificate the same way, verifies the signature,
         sends g^b + signature over (alice, bob, DH, mode, g^a, g^b)
         both: secret = g^ab
2b. RSA: alice makes 32 random bytes k, encrypts them with bob's public key (OAEP), signs
         bob checks alice's certificate and signature, decrypts k,
         answers HMAC(k-derived key, transcript) to prove he got the same k
3. both: HKDF(secret) → AES key + HMAC key, stored in memory for this peer
```
Signing kex and mode stops a man in the middle from downgrading the choice. Signing both names stops a signature from being reused against another user.

### C. Alice sends a message
```
iv, ct = AES-<mode>(aes_key, "Hello")      tag = HMAC(hmac_key, iv ‖ ct)
POST bob/message {from, mode, iv, ct, hmac}
bob: tag OK? → decrypt → show "Hello"      tag wrong → 401, message dropped
     no session? → 409 → alice must run the handshake again
```
The tag is checked **before** decrypting, so altered messages never reach AES.

### D. Admin actions on the CA page (http://127.0.0.1:55551/)
- **Renew:** new certificate, same key, valid from now.
- **Revoke:** the certificate is removed and listed as revoked. Peers get `410 revoked` and refuse to talk to that user. The user clicks **Renew** in their page; the CA refuses the old key, so a new key pair is generated and enrolled.

## 5. Why it is secure (and its limits)

- **Confidentiality:** AES-128 with keys only the two ends know. With DH, old messages stay safe even if an RSA key leaks later (forward secrecy).
- **Integrity:** HMAC-SHA256 over IV and ciphertext.
- **Authentication:** only a CA-signed certificate links a name to a key, and the root is trusted only from a local file.
- **Limits:**
  - RSA key transport has no forward secrecy and could be replayed; use DH for anything that matters.
  - The admin pages have no login (everything runs on 127.0.0.1).
  - Session keys live in memory, so a restart needs a new handshake.

More: [Usage.md](Usage.md) (examples), [Architecture.md](Architecture.md) (API and status codes), [PKI.md](PKI.md) and [CA.md](CA.md) (certificate lifecycle).
