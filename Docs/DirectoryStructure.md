CryptoProject/
├── rsa_dh/        Member 1: primes.py, rsa.py, dh.py, kdf.py, tests/
├── aes/           Member 2: aes_core.py, padding.py, modes.py, tests/
├── sha256_hmac/   Member 3: sha256.py, hmac_sha256.py, tests/
├── ca/            Member 4: server.py (FastAPI), core.py, store.py, schemas.py, tests/
├── pki/           Member 5: config.py, storage.py, enrollment.py, verify.py, tests/
├── messaging/     Member 6: main.py, server.py (FastAPI), client.py, handshake.py, session.py, schemas.py, gui.py, tests/
├── common/        Shared: encoding.py, errors.py, steps.py, x509_codec.py
├── tests/         Everyone: end-to-end test
├── config/        ca.json, alice.json, bob.json, peers.json (settings and enrollment tokens)
├── data/          Generated keys and certificates (gitignored)
├── requirements.txt, .gitignore, CLAUDE.md
