# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

This is a university team project: an end-to-end encrypted messaging app with a simple PKI. It uses Python, **FastAPI + Uvicorn** for HTTP, httpx as the client, and Tkinter for the GUI. The source of truth:

- [Docs/ProjectDesc.md](Docs/ProjectDesc.md): the official requirements. Treat it as fixed and do not edit it.
- [Docs/Architecture.md](Docs/Architecture.md): folder layout, module interfaces (§4), HTTP API and status codes (§5, §11), flows, and the GUI step-logging design (§12).
- [Docs/MemberRoles.md](Docs/MemberRoles.md): what each of the six members owns.

The repo is currently a skeleton. Modules hold signatures that raise `NotImplementedError`.

## Commands

```bash
pip install -r requirements.txt
python -m ca.server                      # CA on :5000; first run writes data/ca/root_ca.crt
cp data/ca/root_ca.crt config/root_ca.crt
python -m messaging.main --id alice      # reads config/alice.json (port 5001)
python -m messaging.main --id bob        # reads config/bob.json (port 5002)
pytest                                   # all tests
pytest aes/                              # one member's tests
pytest aes/tests/test_aes.py::test_name  # single test
```

## Layout: one top-level folder per member

`rsa_dh/` (M1), `aes/` (M2), `sha256_hmac/` (M3), `ca/` (M4), `pki/` (M5), `messaging/` (M6). Each folder has its own `tests/`. Shared code lives in `common/` (encoding, error classes, `steps.py` GUI events, and `x509_codec.py` shared by M4 and M5). The end-to-end test lives in `tests/`. Keep each change inside the folder of the member it belongs to. Modules call each other only through the public functions listed in Architecture.md §4.

`config/` is committed: settings for the CA and each instance, enrollment tokens, and `peers.json`. `data/` holds generated keys and certificates and is gitignored. So is `config/root_ca.crt`.

## Hard constraints

- **Core crypto must be written from scratch.** This covers RSA, DH, AES-128 (CBC + CFB, PKCS#7), SHA-256, and HMAC-SHA256. Never use `hashlib`, `hmac`, `cryptography`, `pycryptodome`, or similar for these operations.
- An X.509/CSR library may be used **only to encode and parse** certificates (`asn1crypto`, in `common/x509_codec.py`). All signing and verification goes through our own `rsa_sign`/`rsa_verify` and `sha256`. Don't use `cryptography`'s certificate builder: it can only sign with its own key objects.
- **Every crypto step must appear in the GUI**: key generation, handshakes, and certificate enroll/renew/fetch/verify. Report each step with `common.steps.emit(category, title, detail)`.
- Private keys never leave `data/<identity>/`. `root_ca.crt` reaches each instance only by a manual copy, never over the network.
- Check peer certificates in this order: CA signature, then validity dates, then subject matches the peer. Abort the handshake if any check fails.

## FastAPI specifics

- Register a `RequestValidationError` handler that returns **400**, not FastAPI's default 422. The team's agreed status codes depend on it.
- The JSON field `from` is a Python keyword, so the Pydantic models use `from_: str = Field(alias="from")`. Binary fields are base64 in JSON.
- In an instance, Tkinter owns the main thread and Uvicorn runs in a daemon thread. Route handlers never touch widgets. They push events to a `queue.Queue`, which the GUI polls with `root.after`.
- Test the APIs with `fastapi.testclient.TestClient`.
