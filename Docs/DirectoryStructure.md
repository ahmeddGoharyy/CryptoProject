CryptoProject/
├── rsa_dh/        Member 1: primes.py, rsa.py, dh.py, kdf.py, tests/
├── aes/           Member 2: aes_core.py, padding.py, modes.py, tests/
├── sha256_hmac/   Member 3: sha256.py, hmac_sha256.py, tests/
├── ca/            Member 4: server.py (FastAPI, :55551, admin page at /), core.py, store.py, config.py, schemas.py, static/, tests/
├── pki/           Member 5: config.py, storage.py, ca_client.py, enrollment.py, verify.py, tests/
├── launcher/      Member 6: app server / control panel (FastAPI, :55550): app.py, registry.py, processes.py, static/, tests/
├── messaging/     Member 6: user instance (FastAPI, :55552+): main.py, node.py, server.py, client.py, handshake.py, messages.py, session.py, schemas.py, ui.py, static/, tests/
├── common/        Shared: encoding.py, errors.py, steps.py, x509_codec.py
├── tests/         Everyone: end-to-end test (real CA + two instances over HTTP), common/ helpers
├── config/        launcher.json, ca.json (committed); users.json, <name>.json, enrollment_tokens.json, root_ca.crt (generated)
├── data/          Generated keys, certificates and logs (gitignored)
├── README.md, requirements.txt, .gitignore, CLAUDE.md
