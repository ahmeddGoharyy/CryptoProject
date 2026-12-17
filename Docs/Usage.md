# Setup and examples of sending and receiving messages

## Setup

You need Python 3.9 or newer. From the project folder:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m launcher
```

`python -m launcher` starts the app server on **http://127.0.0.1:55550/**. The ports are set in `config/launcher.json` (app server, CA, first user) and `config/ca.json` (CA). The project uses `127.0.0.1` rather than `localhost` because `localhost` can resolve to IPv6 first and reach another program on the same port (on macOS, AirPlay Receiver sits on port 5000). The app server then:

1. starts the CA on port 55551. On its first run the CA generates its RSA-2048 key and a self-signed root certificate in `data/ca/`;
2. copies `data/ca/root_ca.crt` to `config/root_ca.crt`. This is the trusted configuration each instance reads;
3. starts one messaging instance for every registered user, on ports 55552, 55553, and so on.

In the control panel, add two users, for example `alice` and `bob`, and click **Open** on each. Each user's page shows its identity, certificate status, peers, a chat window and the **Crypto steps** panel.

To run one piece by hand while debugging (the user must already exist):

```bash
.venv/bin/python -m ca.server --port 55551
.venv/bin/python -m messaging.main --id alice
```

Tests: `.venv/bin/python -m pytest` runs everything, including an end-to-end test that runs a real CA and two instances over HTTP.

## What happens when an instance starts

alice's Crypto steps panel shows the following:

```
KEYGEN  Generating RSA-2048 key pair          Miller-Rabin primes p, q; e = 65537; d = e⁻¹ mod φ(n)
KEYGEN  RSA key pair generated                2048-bit modulus
KEYGEN  Private key stored locally            data/alice/alice.key (mode 0600, never sent); n = 0xaba174db…
CERT    No usable certificate; enrolling with the CA
CERT    CSR built and signed                  CN=alice, RSA public key n = 0xaba174db…, signed with own private key
CERT    POST /enroll → HTTP 201
CERT    CA signature OK (alice)               RSA-SHA256 verified with root CN=Project Root CA
CERT    Validity dates OK (alice)             19:22:02 → 19:27:02
CERT    Subject matches alice                 CN=alice, serial 1156994509087314604
CERT    Certificate issued and stored         valid until 19:27:02, data/alice/alice.crt
```

Five minutes later the certificate expires and the instance renews it by itself ("Stored certificate has expired; renewing", "POST /renew → HTTP 200", …).

## Example 1: signed Diffie-Hellman with AES-CBC

In alice's page, pick **bob**, choose **Diffie-Hellman** and **CBC**, and click **Start handshake**. The browser calls the instance's own GUI API:

```bash
curl -X POST 127.0.0.1:55552/ui/handshake -H 'content-type: application/json' \
     -d '{"peer": "bob", "kex": "DH", "mode": "CBC"}'
# {"status": "established", "kex": "DH", "mode": "CBC"}
```

On the wire, alice's instance sends this to bob (binary fields are base64, shortened here):

```json
POST http://127.0.0.1:55553/handshake
{"from": "alice", "kex": "DH", "mode": "CBC",
 "dh_pub": "ouxT0XyWHtI…", "signature": "W1v0d1nE…"}
```

bob fetches alice's certificate from the CA, verifies it, checks the signature, and answers:

```json
200 {"from": "bob", "dh_pub": "d5h9NS+1Nvc…", "signature": "Kq3m…"}
```

bob's Crypto steps panel:

```
HANDSHAKE  Handshake request from alice              alice chose signed Diffie-Hellman and AES-128-CBC
CERT       Fetched alice's certificate from the CA   GET /certificate/alice
CERT       CA signature OK (alice)
CERT       Validity dates OK (alice)
CERT       Subject matches alice
CERT       alice's RSA public key extracted          n = 0xaba174db…, e = 65537
HANDSHAKE  alice's DH value g^a received, signature OK
KEYGEN     Ephemeral Diffie–Hellman key pair generated
HANDSHAKE  Diffie–Hellman shared secret computed
HANDSHAKE  Sending signed DH value g^b               RSA signature over kex‖mode‖g^a‖g^b
HANDSHAKE  AES and HMAC session keys derived
HANDSHAKE  Secure session with alice established     signed Diffie-Hellman, AES-128-CBC + HMAC-SHA256; key check value 90d40006
```

alice's panel ends with the same **key check value**. Both sides derived the same keys without ever sending them.

### Sending a message

Type "Hello Bob" in alice's chat and press Send:

```bash
curl -X POST 127.0.0.1:55552/ui/send -H 'content-type: application/json' \
     -d '{"peer": "bob", "text": "Hello Bob"}'
# {"status": "delivered"}
```

What goes over the network contains no plaintext:

```json
POST http://127.0.0.1:55553/message
{"from": "alice", "mode": "CBC",
 "iv": "ktl8Gb8INzA…", "ciphertext": "3bPq…", "hmac": "nL1adO+t55Y…"}
```

bob checks the HMAC over `iv ‖ ciphertext` first and decrypts only if it matches. "Hello Bob" then appears in his chat, labelled AES-CBC. His panel shows `HMAC OK (message from alice)` and `AES-128-CBC decrypt`. alice's panel shows `AES-128-CBC encrypt`, `HMAC-SHA256 tag computed` and `Message delivered to bob`.

## Example 2: RSA key transport with AES-CFB

From bob's page choose **RSA** and **CFB** and start the handshake with alice. The new session replaces the old one on both sides:

```json
POST http://127.0.0.1:55552/handshake
{"from": "bob", "kex": "RSA", "mode": "CFB", "wrapped_key": "…256 bytes…", "signature": "…"}

200 {"from": "alice", "confirm": "N9cLSU+uXB4…"}
```

bob generated 32 random bytes, encrypted them with RSA-OAEP to alice's certified key, and signed the request. alice decrypted them and proved it with the HMAC `confirm`. Messages now use AES-CFB, with no padding, so a 17-byte message gives a 17-byte ciphertext.

## What failures look like

| Try this | Result |
|---|---|
| Stop the CA in the control panel, then start a handshake | error toast: "CA unreachable …"; an existing session keeps working |
| Handshake with a user whose certificate has expired | "the CA reports that bob's certificate has expired"; handshake aborted |
| Edit one byte of a message in transit | receiver answers 401 and drops the message; toast "Message from alice dropped: HMAC mismatch" |
| Peer restarted and lost the session | sender gets 409 and the toast "Run the handshake again"; after a new handshake messages flow again |
| Revoke bob on the CA page (http://127.0.0.1:55551/) | alice's next handshake fails: "bob's certificate was revoked". Bob clicks **Renew**: new RSA key, new certificate, handshakes work again |
| Click **Renew** while the certificate is still valid | toast with the CA's answer: 409 "has not expired yet" |
| Replace `data/bob/bob.crt` with another certificate | bob sees it is not his (wrong key or CA signature) and fetches his real one from the CA again; peers never use the local file anyway, they always fetch from the CA |
