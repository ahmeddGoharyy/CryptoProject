# Certificate Authority (Member 4)

The CA is the trusted third party of the PKI. It signs a certificate that binds an identity (for example `alice`) to that instance's RSA public key. Instances trust it because its root certificate is copied to them as a local file (the app server does it), not downloaded over the network.

Code: `ca/` (`server.py`, `core.py`, `store.py`, `config.py`, `schemas.py`, `static/` for the admin page) plus `common/x509_codec.py`, shared with Member 5.

## Running it

```bash
python -m launcher                 # normal way: the app server starts the CA on :55551
python -m ca.server --port 55551    # by hand, for debugging (--port defaults to config/ca.json)
```

On the first run the CA:

1. generates its RSA key pair with Member 1's `rsa_generate_keypair` and saves it to `data/ca/ca.key` (never sent anywhere, gitignored);
2. builds a self-signed root certificate (`CN=Project Root CA`, valid 10 years) and writes `data/ca/root_ca.crt`.

On later runs it reloads the same key, so the CA identity never changes. Each step is written to the console log and to the activity list of the admin page.

## Admin page

Open **http://127.0.0.1:55551/** (or **Open** next to the CA in the control panel). It shows:

- a summary: valid, expired and revoked certificates, users authorized but not enrolled yet, certificate lifetime;
- the root certificate (subject, serial, key, SHA-256 fingerprint, self-signature check);
- every issued certificate with its status, a live countdown to expiry, serial, key and fingerprint, and whether the CA's signature on the stored file still verifies (a tampered file is flagged);
- per certificate: **Details** (all fields + PEM, copy), **Renew** (new certificate for the same key, valid from now), **⬇** (download PEM), **Revoke** (with an RFC 5280 reason);
- the revocation list and a live activity log.

**Revoke** moves the certificate to `data/ca/revoked/` and adds it to `data/ca/revoked.json`. `GET /certificate/<id>` then answers `410` with reason `revoked`, so no peer trusts it again, and the CA refuses to certify the same public key again (`403 key_revoked`): the instance must generate a new key pair. Each instance asks the CA about its own certificate every 5 seconds (`messaging/node.py`); on `410 revoked` it drops its sessions, shows "Revoked", makes a new key pair and enrolls again by itself. To stop a user from getting any certificate, remove the user in the control panel, which revokes its enrollment token.

## Settings (`config/ca.json`)

| Key | Meaning |
|---|---|
| `port` | CA port (55551); `--port` on the command line overrides it |
| `cert_validity_seconds` | lifetime of issued certificates (300 s, short on purpose to demo renewal) |

The enrollment tokens are in `config/enrollment_tokens.json`, next to `ca.json`: `{identity: secret token}`. A token proves who may ask for which identity. The app server adds a token when a user is created, so the CA **re-reads both files on every `/enroll` and `/renew`**. The token file is gitignored because every machine has its own users; if it is missing, no user can enroll yet.

## API

CSRs and certificates are sent as PEM text in JSON.

| Route | Body | Success | Errors |
|---|---|---|---|
| `POST /enroll` | `{csr, token}` | `201 {certificate}` | 400 bad CSR or bad CSR signature · 401 unknown token · 403 token does not allow this identity · 409 already enrolled |
| `POST /renew` | `{csr, token}` | `200 {certificate}` | 400 · 401 · 403 (also `key_revoked`) · 404 never enrolled · 409 certificate has not expired yet |
| `GET /certificate/{identity}` | none | `200 {certificate}` | 404 unknown · 410 expired or revoked (the body has `reason`: `expired` or `revoked`) |
| `GET /health` | none | `200 {status: "ok"}` | none |

Malformed JSON or missing fields answer **400** (not FastAPI's default 422).

The CA handles one enroll, renew, revoke or admin-renew request at a time (a lock in `ca/core.py`), so the same name can never be enrolled twice by two simultaneous requests.

Limits to know: the admin page and `/admin/api/*` have no login (the CA listens on `127.0.0.1` only), and the enrollment tokens are stored in plain text.

## What the CA checks before signing

In this order; nothing is signed until all pass:

1. The CSR parses (otherwise 400).
2. The token is known (otherwise 401).
3. The token belongs to the identity named in the CSR (otherwise 403). This is how the CA decides an instance may claim that identity.
4. The CSR's own signature verifies with the public key inside it (otherwise 400). This proves the requester holds the matching private key.
5. For `/enroll`, no certificate exists yet (409). For `/renew`, the stored one exists (404) and has expired (409).

## Certificate lifecycle (CA side)

```
no certificate --/enroll--> valid --(validity ends)--> expired --/renew--> valid
```

The root certificate is marked `CA:TRUE` (key usage: certificate signing); issued certificates are `CA:FALSE` (digital signature). That is what lets standard tools such as OpenSSL accept the chain (`openssl verify -CAfile root_ca.crt alice.crt` prints OK). Issued certificates are X.509 v3 with `CN=<identity>`, issuer `CN=Project Root CA`, a random serial, the validity window and the instance's RSA public key. The signature is `rsa_sign(ca_priv, tbs_certificate)` using our own RSA and SHA-256. A renewed certificate replaces the stored one, and may carry a new public key.

Certificates are stored in `data/ca/issued/<identity>.crt`. Identities are limited to letters, digits, `_`, `.`, `-` (max 64, not starting with a dot) so a request can never reach other files.

The instance side of the lifecycle is described in `Docs/PKI.md`.
