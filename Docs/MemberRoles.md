Member 1: RSA and Diffie-Hellman from scratch
Folder: rsa_dh/ (primes.py, rsa.py, dh.py, kdf.py, tests/)
RSA: prime generation (Miller-Rabin test), modular inverse, fast modular exponentiation, key generation, encrypt/decrypt.
RSA signatures: sign and verify, using Member 3's SHA-256. The CA signs certificates with these, and endpoints check them.
Diffie-Hellman: safe prime p and generator g, private/public value generation, shared-secret computation.
Key derivation: turn the DH shared secret into a 128-bit AES key (for example, SHA-256 of the secret, cut to 16 bytes).
Explains: the maths behind RSA and DH, and why DH needs certificates to stop a man-in-the-middle attack.


Member 2: AES-128 from scratch (CBC and CFB modes)
Folder: aes/ (aes_core.py, padding.py, modes.py, tests/)
Core AES: S-box, key expansion, SubBytes, ShiftRows, MixColumns, AddRoundKey, and the inverse steps for decryption.
CBC mode: random IV, PKCS#7 padding, encrypt and decrypt.
CFB mode: a random IV and no padding needed. I've taken "CBF" to mean CFB, since that's the standard mode name.
Test vectors: check the output against official test values from NIST FIPS-197.
Explains: the AES rounds and how CBC and CFB differ.


Member 3: SHA-256 from scratch
Folder: sha256_hmac/ (sha256.py, hmac_sha256.py, tests/)
Core SHA-256: message padding, message schedule, 64 compression rounds, round constants.
HMAC-SHA256: used to protect message integrity in transit.
Test vectors: check the output against known hashes such as "abc" and the empty string.
Helps others: gives Member 1 the hash used for signing, and Member 4 the certificate fingerprints.
Explains: how hashing works and why signatures and integrity checks need it.
SHA-256 is the smallest of the six parts, so Member 3 should also write the crypto section of the documentation.


Member 4: CA server
Folder: ca/ (server.py, core.py, store.py, schemas.py, tests/), plus common/x509_codec.py shared with Member 5
First run: create the CA's RSA key pair and a self-signed root certificate, then export the root certificate so it can be installed on every instance in advance.
HTTP API (FastAPI app, run by Uvicorn):
POST /enroll takes a CSR and returns a signed certificate.
POST /renew renews an expired certificate.
GET /certificate/<identity> returns the certificate for that identity.
Checks before signing: the CSR's own signature, and whether the requester is allowed to claim that identity (for example, with a pre-shared enrollment token).
Signing: issue an X.509 certificate with a validity period, signed with Member 1's RSA.
Storage and errors: keep a store of issued certificates, and send proper error codes for rejected, missing or malformed requests.
Explains: the PKI architecture and the CA side of the certificate lifecycle.


Member 5: Instance initialization and certificate handling
Folder: pki/ (config.py, storage.py, enrollment.py, verify.py, tests/), plus common/x509_codec.py shared with Member 4
Startup: load the instance's settings (its identity, its port, the CA address and the trusted root certificate), then generate its RSA and DH keys.
Certificate check: if there's no certificate, build a CSR and enroll; if the certificate has expired, renew it.
Local storage: keep the certificate and private key safely on the instance. The private key never leaves it.
Peer certificates:
Fetch the peer's certificate from the CA.
Check the CA signature, the validity dates and that the identity is really the peer.
Extract the peer's public key.
Abort the connection if any check fails.
Errors: handle a missing, expired, invalid or untrusted certificate, and a CA that's offline.
Explains: enrollment, renewal and verification from the instance's side.



Member 6: Messaging app server and networking
Folder: messaging/ (main.py, server.py, client.py, handshake.py, session.py, schemas.py, gui.py, tests/)
Instance HTTP server (FastAPI, run by Uvicorn in a background thread so Tkinter keeps the main thread):
/handshake runs the key exchange.
/message receives encrypted messages.
Key exchange: A and B swap DH public values, each signed with its own RSA key. Each side checks the other's signature against the public key from the verified certificate (Member 5's code), then both compute the same AES key.
Messaging: encrypt with AES plus HMAC and send with HTTP POST. On arrival, check the HMAC and decrypt.
Errors: handle malformed requests, key mismatches and failed handshakes, with the right HTTP response codes.
GUI: a simple Tkinter interface showing identity, certificate status, a peer selector, a chat window, error pop-ups, and a "Crypto steps" panel that lists every key generation, handshake and certificate step (ProjectDesc requires this).
Explains: the full flow from handshake to a delivered message.

Everyone
Each member works only inside their own folder and keeps their tests in that folder's tests/.
common/ holds the shared code (encoding helpers, error classes, the crypto-step events for the GUI, and the X.509 codec). Agree on it on day 1.
Each member calls common.steps.emit(...) at the key cryptographic steps in their code, so the GUI can show them.
Everyone writes the end-to-end test in tests/ together.
See Architecture.md section 3 for the full folder layout.
