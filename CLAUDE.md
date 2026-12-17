# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

This is a university team project: an end-to-end encrypted messaging app with a simple PKI. It uses Python, **FastAPI + Uvicorn** for HTTP, httpx as the client, and web GUIs in vanilla HTML/CSS/JS with no build step (`launcher/static/`, `messaging/static/`). The source of truth:

- [Docs/ProjectDesc.md](Docs/ProjectDesc.md): the official requirements. Treat it as fixed and do not edit it.
- [Docs/Architecture.md](Docs/Architecture.md): folder layout, module interfaces (§4), HTTP API and status codes (§5, §11), flows, and the GUI step-logging design (§12).
- [Docs/MemberRoles.md](Docs/MemberRoles.md): what each of the six members owns.
- [Docs/Crypto.md](Docs/Crypto.md): how each primitive is implemented and tested. [Docs/CA.md](Docs/CA.md) and [Docs/PKI.md](Docs/PKI.md): the certificate lifecycle from the CA's and the instance's side. [Docs/Usage.md](Docs/Usage.md): setup and message examples.

**Implementation status.** Everything in the project description is implemented and covered by tests (`pytest`, about 200 tests in every folder, plus an end-to-end test in `tests/`). Instance code layout: `messaging/node.py` is the glue (certificate upkeep, sessions, GUI actions, peer requests); `handshake.py` holds both key exchanges; `messages.py` holds encrypt-then-MAC. `pki/verify.fetch_and_verify(identity, peer_id)` takes the caller's identity first, because the CA URL and trusted root come from that instance's config.

**Testing pattern.** `pki/`, `messaging/` and `tests/` monkeypatch `pki.config.CONFIG_DIR`, `pki.storage.DATA_DIR` and `pki.verify._now` (a shared clock for expiring certificates), and use 1024-bit RSA keys (`"rsa_bits"` in the instance config, `key_bits` in `CAConfig`) for speed.

## Runtime topology

`python -m launcher` starts the **app server on :55550**: the control panel, plus the user directory at `GET /api/users`. It starts the **CA on :55551** (`python -m ca.server --port 55551`) and one **user instance per registered user on :55552+** (`python -m messaging.main --id <name>`) as child processes, logging to `data/logs/`. Adding a user writes `config/<name>.json`, puts its enrollment token into `config/enrollment_tokens.json` (rebuilt from the user configs at startup), and registers it in `config/users.json`. Instances read the directory to discover peers each time their page polls. The launcher copies `data/ca/root_ca.crt` to `config/root_ca.crt` locally.

## Commands

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # system Python lacks httpx
.venv/bin/python -m launcher             # everything; control panel at http://127.0.0.1:55550/
python -m messaging.main --id alice      # one instance by hand (user must already be added)
pytest                                   # all tests
pytest aes/                              # one member's tests
pytest aes/tests/test_aes.py::test_name  # single test
```

## Layout: one top-level folder per member

`rsa_dh/` (M1), `aes/` (M2), `sha256_hmac/` (M3), `ca/` (M4), `pki/` (M5), `launcher/` + `messaging/` (M6). Each folder has its own `tests/`. Shared code lives in `common/` (encoding, error classes, `steps.py` GUI events, and `x509_codec.py` shared by M4 and M5). The end-to-end test lives in `tests/`. Keep each change inside the folder of the member it belongs to. Modules call each other only through the public functions listed in Architecture.md §4.

Only `config/launcher.json` and `config/ca.json` are committed. Per-user configs, `users.json`, `enrollment_tokens.json` and `root_ca.crt` are generated and gitignored, and so is `data/` (keys, certificates, logs). There is no static peer list.

## Hard constraints

- **Core crypto must be written from scratch.** This covers RSA, DH, AES-128 (CBC + CFB, PKCS#7), SHA-256, and HMAC-SHA256. Never use `hashlib`, `hmac`, `cryptography`, `pycryptodome`, or similar for these operations.
- An X.509/CSR library may be used **only to encode and parse** certificates (`asn1crypto`, in `common/x509_codec.py`). All signing and verification goes through our own `rsa_sign`/`rsa_verify` and `sha256`. Don't use `cryptography`'s certificate builder: it can only sign with its own key objects.
- **Every crypto step must appear in the GUI**: key generation, handshakes, and certificate enroll/renew/fetch/verify. Report each step with `common.steps.emit(category, title, detail)`.
- Private keys never leave `data/<identity>/`. `root_ca.crt` reaches instances only through a local file copy (done by the launcher), never over the network.
- Check peer certificates in this order: CA signature, then validity dates, then subject matches the peer. Abort the handshake if any check fails.
- The handshake initiator picks the key exchange (`DH` = signed Diffie-Hellman, or `RSA` = key transport) and the cipher mode (`CBC`/`CFB`). Both are fixed for the session, and every signature covers `kex‖mode`. See Architecture.md §7. `hub.on_handshake(peer, kex, mode)`, `hub.on_send(peer, text)`; call `hub.set_session(peer, True, kex, mode)` on both sides.

## FastAPI specifics

- Register a `RequestValidationError` handler that returns **400**, not FastAPI's default 422. The team's agreed status codes depend on it.
- The JSON field `from` is a Python keyword, so the Pydantic models use `from_: str = Field(alias="from")`. Binary fields are base64 in JSON.
- **Keep it simple: no threads, locks, asyncio or live push.** This is a deliberate team decision. Pages poll their server (instance `GET /ui/state?since=N` every second, control panel `/api/status`, CA page `/admin/api/overview`). Periodic work happens inside those polls: `Node.refresh()` updates peers and renews the certificate; `/api/users` and `/api/status` copy the root certificate.
- The GUI is the instance's own FastAPI app: `/` serves the page and `/ui/*` serves its API. `messaging/ui.py`'s `UIHub` holds the page state plus a numbered event list (steps, messages, errors). Update the GUI by calling `hub.step/message/error/set_session/set_cert/set_peers`. Wire crypto steps with `common.steps.subscribe(hub.step)`.
- The CA has its own admin page at `/` (list, details, renew, revoke, revocation list, activity); its admin API is under `/admin/api/`.
- No fake or demo data in the GUIs; panels start empty and show empty-state hints.
- Test the APIs with `fastapi.testclient.TestClient`.
