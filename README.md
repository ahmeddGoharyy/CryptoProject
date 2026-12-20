# End-to-end encrypted messaging with a simple PKI

Two or more instances exchange messages over HTTP, encrypted with AES-128 (CBC or CFB) and authenticated with HMAC-SHA256. The session keys come from a signed Diffie-Hellman exchange or from RSA key transport. A small Certificate Authority issues X.509 certificates that bind each identity to its RSA key, and each side verifies the other's certificate before trusting it. RSA, Diffie-Hellman, AES, SHA-256 and HMAC are written from scratch.

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m launcher        # control panel at http://127.0.0.1:55550/

openssl x509 -in data/gohary/gohary.crt -noout -text. # to view cert in terminal


# wireshark filters

tcp port 55551 or tcp port 55552 or tcp port 55553. # Capture 
http.request.uri == "/message" || http.request.uri == "/handshake"   # display
```

Add two users in the control panel, open both, run a handshake and send a message. Every key generation, certificate check, handshake step and encryption appears in each page's **Crypto steps** panel.

## Documentation

| Document | Content |
|---|---|
| [Docs/ProjectDesc.md](Docs/ProjectDesc.md) | the official requirements |
| [Docs/Explainer.md](Docs/Explainer.md) | **start here**: the whole project on one page (pieces, data, crypto, flows) |
| [Docs/Usage.md](Docs/Usage.md) | setup, and examples of sending and receiving messages |
| [Docs/Architecture.md](Docs/Architecture.md) | components, HTTP API, handshake and message flows, error handling |
| [Docs/Crypto.md](Docs/Crypto.md) | how each cryptographic algorithm is implemented and tested |
| [Docs/CA.md](Docs/CA.md) | the Certificate Authority: keys, API, checks, CA-side lifecycle |
| [Docs/PKI.md](Docs/PKI.md) | the instance side: enrollment, renewal, retrieval, verification |
| [Docs/MemberRoles.md](Docs/MemberRoles.md) | who owns what |


