# PKI on the instance side (Member 5)

This document covers the certificate lifecycle as an instance sees it: enrollment, renewal, retrieval of a peer's certificate, and verification. The CA side is described in `Docs/CA.md`, the overall picture in `Docs/Architecture.md` sections 6 and 9.

Code: `pki/` (`config.py`, `storage.py`, `ca_client.py`, `enrollment.py`, `verify.py`) plus `build_csr` in `common/x509_codec.py`.

## Trust anchor

Each instance trusts exactly one thing at the start: `config/root_ca.crt`. The app server copies it from `data/ca/root_ca.crt` after the CA's first run, as a local file. That copy stands in for the "trusted initial configuration" in the project description. The instance never downloads the root certificate over the network.

`pki.verify.load_root` reads that file and checks that it is a valid self-signed certificate: its own signature verifies with the public key inside it. If the file is missing, nothing else works, and the instance reports "trusted root certificate … is missing".

## What is stored where

| File | Content | Who sees it |
|---|---|---|
| `config/<id>.json` | identity, port, CA URL, enrollment token, path of the trusted root | written by the app server |
| `data/<id>/<id>.key` | RSA key pair as JSON hex `{e, p, q, d}`, file mode `0600` | this instance only, never sent anywhere |
| `data/<id>/<id>.crt` | PEM certificate issued by the CA | anyone (it is public) |

Both files are written atomically (temporary file, then rename), so a crash never leaves half a key.

## Enrollment and renewal: `ensure_certificate(identity)`

```
load or generate RSA key pair ──► load trusted root ──► classify the stored certificate
                                                          │
        ┌─────────────────────────────┬──────────────────┼────────────────────────────┐
        ▼                             ▼                  ▼                            ▼
     VALID                         EXPIRED            MISSING                     UNUSABLE
   use it as is                  POST /renew          POST /enroll               (not ours: other key,
                                                                                  other subject, other CA)
                                                                                  POST /enroll
```

1. **Key pair.** On first start the instance generates an RSA-2048 key pair with Member 1's `rsa_generate_keypair` and saves it to `data/<id>/<id>.key`. Later starts load the same key. Renewal keeps the key.
2. **CSR.** `build_csr(identity, pub, priv)` builds a PKCS#10 request with subject `CN=<identity>` and the RSA public key, and signs the request body with our own `rsa_sign`. That signature proves to the CA that the requester holds the private key. Only the CSR (public key and signature) and the enrollment token go to the CA.
3. **The CA's answer is checked too.** Before storing a certificate the instance runs the same three checks it uses for peers (below). It also checks that the certificate carries *its own* public key. A CA that answers with something else is rejected.
4. **Recovery.**
   - `/enroll` answers 409 when the CA already holds a certificate for us, for example after `data/<id>/<id>.crt` was deleted. The instance then fetches that certificate with `GET /certificate/<id>` and keeps it if it carries our public key.
   - If the key was lost as well, the CA's certificate belongs to a key we no longer have. The instance reports that the certificate can only be replaced once it expires, and enrolls again after that.
   - `/renew` answers 404 when the CA has no record of us, for example when its data was reset. The instance then enrolls from scratch.

Errors map to the shared exceptions:

| Situation | Exception | GUI |
|---|---|---|
| CA not reachable | `CAUnavailableError` | error toast; retried on the next page poll |
| CA refuses (400 / 401 / 403 / 409) | `EnrollmentError` with the CA's reason | error toast |
| Root missing, or the CA's certificate fails verification | `CertError` | error toast |

**Staying valid.** Certificates live 300 s on purpose (`cert_validity_seconds` in `config/ca.json`), so renewal can be shown. There is no background thread: each time the user's page polls its instance (every second), `Node.refresh()` checks the stored certificate locally, without a network call, and renews it with the CA once it has expired. The instance also checks before it starts a handshake, because the peer is about to fetch our certificate from the CA. Keep each user's page open during a demo; a closed page renews when it is opened again.

**Revocation.** The CA administrator can revoke a certificate on the CA page. From then on peers get `410 revoked` and refuse to handshake. The user clicks **Renew**: the CA refuses the revoked key (`403 key_revoked`), so the instance deletes it, generates a new key pair and enrolls. If the administrator instead *renews* a certificate on the CA page, the instance picks the new one up when its own copy expires (its `/renew` gets 409 and it fetches the CA's newer certificate).

**Renew button.** In the GUI it calls `renew_now`. For an expired certificate it renews it. For a valid one it still sends `/renew`, so the CA's rule is visible: the CA answers 409 because it renews only expired certificates.

## Retrieval and verification: `fetch_and_verify(identity, peer_id)`

Both sides call it in every handshake. The initiator checks the responder before sending anything; the responder checks the initiator before answering.

1. `GET /certificate/<peer_id>` from the CA. A 404 (unknown peer) or 410 (expired) becomes `CertError`, and an unreachable CA becomes `CAUnavailableError`.
2. **CA signature.** The certificate's issuer must be our root's subject (`Project Root CA`), and `rsa_verify(root_pub, cert.tbs, cert.signature)` must be true.
3. **Validity dates.** The check is `not_before ≤ now < not_after`, in UTC.
4. **Identity.** The certificate's subject must equal `peer_id`. This check stops mallory from presenting her own valid certificate while claiming to be bob.
5. The function returns the certified RSA public key `(n, e)`, which the handshake uses to verify the peer's signature and, for RSA key transport, to encrypt the session secret.

The checks run in exactly this order and the first failure raises `CertError`, which aborts the handshake. A responder answers 401 in that case. Each passing check is shown as a `CERT` step in the GUI ("CA signature OK", "Validity dates OK", "Subject matches bob", "bob's RSA public key extracted").

## Tests

`pki/tests/test_pki.py` runs a real CA in-process (TestClient) with a clock the tests can move forward. It covers:

- first enrollment;
- reuse of a valid certificate without calling the CA;
- renewal after expiry;
- recovery of a lost certificate file, and the refusal after a lost key;
- a wrong token, a CA that is offline, and a missing root;
- the Renew button on a valid certificate;
- peer retrieval, plus forged, tampered, expired, wrong-subject and garbage certificates.
