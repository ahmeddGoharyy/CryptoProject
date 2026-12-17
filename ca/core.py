"""Member 4: CA key pair, self-signed root certificate, CSR checks, certificate signing."""

import json
import logging
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ca import store
from ca.config import DEFAULT_CONFIG_PATH, DEFAULT_DATA_DIR, CAConfig, load_config
from common import x509_codec
from rsa_dh.rsa import rsa_generate_keypair, rsa_sign, rsa_verify
from sha256_hmac.sha256 import sha256

log = logging.getLogger("ca")


class CAError(Exception):
    """A request the CA refuses. `status` is the HTTP code the server answers with."""

    status = 500

    def __init__(self, message: str, reason: str = None):
        super().__init__(message)
        self.message = message
        self.reason = reason  # machine-readable hint for clients: "expired", "revoked", "key_revoked"


class BadRequest(CAError):
    status = 400


class Unauthorized(CAError):
    status = 401


class Forbidden(CAError):
    status = 403


class NotFound(CAError):
    status = 404


class Conflict(CAError):
    status = 409


class Gone(CAError):
    status = 410


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# RFC 5280 CRLReason names offered in the admin page.
REVOCATION_REASONS = ("unspecified", "keyCompromise", "affiliationChanged", "superseded", "cessationOfOperation")


def _modulus_id(rsa_pub) -> str:
    """Identifies an RSA public key in the revocation list: SHA-256 of the modulus, hex."""
    n = rsa_pub[0]
    return sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).hex()


class CertificateAuthority:
    """Holds the CA key pair and root certificate and issues certificates.

    `clock` is injectable so tests can move time forward to expire certificates.
    """

    def __init__(self, data_dir=DEFAULT_DATA_DIR, config: CAConfig = None, clock=_utcnow, config_path=None):
        """`config_path`: config file that is re-read on every /enroll and /renew, together with
        enrollment_tokens.json next to it, because the app server adds tokens there while the CA
        is running. With an explicit
        `config` object and no path (tests), the settings stay fixed."""
        self.data_dir = Path(data_dir)
        if config is None:
            config_path = config_path or DEFAULT_CONFIG_PATH
            config = load_config(config_path)
        self.config = config
        self.config_path = config_path
        self.clock = clock
        self.issued_dir = self.data_dir / "issued"
        self.pub = None       # (n, e)
        self.priv = None      # (p, q, d), or (n, d) from an older CA key file
        self.root_cert = b""  # PEM
        self.activity = []  # recent events for the admin page: [{id, time, level, message}]

    def _note(self, level: str, message: str, *args) -> None:
        """Log a CA event to the console and keep it for the admin page's activity list."""
        text = message % args if args else message
        log.log(logging.WARNING if level == "WARNING" else logging.INFO, text)
        next_id = self.activity[-1]["id"] + 1 if self.activity else 1
        self.activity.append({"id": next_id, "time": self.clock().isoformat(), "level": level, "message": text})
        self.activity = self.activity[-300:]  # keep the most recent events only

    @property
    def revoked_path(self) -> Path:
        return self.data_dir / "revoked.json"

    def revoked(self) -> list:
        """Revocation list: [{identity, serial, revoked_at, reason, not_after, key_id}], oldest first."""
        try:
            return json.loads(self.revoked_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []

    def _is_key_revoked(self, rsa_pub) -> bool:
        key_id = _modulus_id(rsa_pub)
        return any(entry["key_id"] == key_id for entry in self.revoked())

    # ------------------------------------------------------------ root key + certificate

    @property
    def key_path(self) -> Path:
        return self.data_dir / "ca.key"

    @property
    def root_cert_path(self) -> Path:
        return self.data_dir / "root_ca.crt"

    def load_or_create(self) -> "CertificateAuthority":
        """First run: generate the CA RSA key pair and a self-signed root certificate.

        Later runs load the saved key. If the root certificate file was deleted it is rebuilt
        from the same key, so a restart never changes the CA identity.
        """
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if self.key_path.exists():
            self._load_key()
            log.info("CA key loaded from %s", self.key_path)
        else:
            log.info("first run: generating %d-bit CA RSA key pair (may take a while)", self.config.key_bits)
            self.pub, self.priv = rsa_generate_keypair(self.config.key_bits)
            self._save_key()
            log.info("CA key pair generated, n = 0x%x...", self.pub[0] >> (self.pub[0].bit_length() - 32))
        if self.root_cert_path.exists():
            self.root_cert = self.root_cert_path.read_bytes()
        else:
            self.root_cert = self._build_root_certificate()
            self.root_cert_path.write_bytes(self.root_cert)
            log.info("self-signed root certificate written to %s", self.root_cert_path)
        return self

    def _save_key(self) -> None:
        p, q, d = self.priv
        e = self.pub[1]
        key = {"p": hex(p), "q": hex(q), "d": hex(d), "e": hex(e)}
        self.key_path.write_text(json.dumps(key), encoding="utf-8")
        self.key_path.chmod(0o600)  # the CA's private key: readable by this user only

    def _load_key(self) -> None:
        raw = json.loads(self.key_path.read_text(encoding="utf-8"))
        e, d = int(raw["e"], 16), int(raw["d"], 16)
        if "p" in raw or "q" in raw:
            p, q = int(raw["p"], 16), int(raw["q"], 16)
            self.pub, self.priv = (p * q, e), (p, q, d)
        else:
            n = int(raw["n"], 16)
            self.pub, self.priv = (n, e), (n, d)

    def _build_root_certificate(self) -> bytes:
        now = self.clock()
        tbs = x509_codec.build_tbs_certificate(
            subject=self.config.root_subject,
            issuer=self.config.root_subject,
            serial=1,
            not_before=now,
            not_after=now + timedelta(days=self.config.root_validity_days),
            rsa_pub=self.pub,
            is_ca=True,
        )
        return x509_codec.assemble_certificate(tbs, rsa_sign(self.priv, tbs))

    # ------------------------------------------------------------ checking a request

    def _reload_config(self) -> None:
        """Pick up tokens added or revoked since the last request. Keeps the old settings if the
        file cannot be read right now."""
        if self.config_path is None:
            return
        try:
            self.config = load_config(self.config_path)
        except (OSError, ValueError) as exc:
            log.warning("could not re-read %s (%s); using previous settings", self.config_path, exc)

    def _identity_for_token(self, token: str):
        """Return the identity a token belongs to, or None. Constant-time compare per token."""
        match = None
        for identity, expected in self.config.enrollment_tokens.items():
            if secrets.compare_digest(expected.encode(), token.encode()):
                match = identity
        return match

    def _check_request(self, csr_pem: bytes, token: str) -> dict:
        """Validate a CSR + token and return the parsed CSR.

        Order: well-formed CSR (400), known token (401), token allows this identity (403),
        CSR signature valid (400). Nothing is signed before all four pass.
        """
        self._reload_config()
        try:
            csr = x509_codec.parse_csr(csr_pem)
        except ValueError as exc:
            self._note("WARNING", "rejected: malformed CSR (%s)", exc)
            raise BadRequest(f"malformed CSR: {exc}") from None
        identity = csr["identity"]
        if not store.is_valid_identity(identity):
            raise BadRequest("CSR identity has unsupported characters")
        owner = self._identity_for_token(token)
        if owner is None:
            self._note("WARNING", "rejected: unknown enrollment token (CSR claims %r)", identity)
            raise Unauthorized("invalid enrollment token")
        if owner != identity:
            self._note("WARNING", "rejected: token for %r used to claim identity %r", owner, identity)
            raise Forbidden(f"this token does not allow identity {identity!r}")
        if not rsa_verify(csr["rsa_pub"], csr["tbs"], csr["signature"]):
            self._note("WARNING", "rejected: CSR signature for %r does not verify", identity)
            raise BadRequest("CSR signature is invalid")
        if self._is_key_revoked(csr["rsa_pub"]):
            self._note("WARNING", "rejected: %r asked to certify a public key that was revoked", identity)
            raise Forbidden("this public key was revoked; generate a new key pair", reason="key_revoked")
        self._note("INFO", "CSR for %r checked: token OK, signature OK", identity)
        return csr

    # ------------------------------------------------------------ signing

    def _sign_certificate(self, identity: str, rsa_pub) -> bytes:
        now = self.clock()
        tbs = x509_codec.build_tbs_certificate(
            subject=identity,
            issuer=self.config.root_subject,
            serial=secrets.randbits(63) + 1,
            not_before=now,
            not_after=now + timedelta(seconds=self.config.cert_validity_seconds),
            rsa_pub=rsa_pub,
        )
        cert = x509_codec.assemble_certificate(tbs, rsa_sign(self.priv, tbs))
        store.save_certificate(identity, cert, self.issued_dir)
        self._note("INFO", "certificate signed and stored for %r (valid %ds)", identity, self.config.cert_validity_seconds)
        return cert

    def issue_certificate(self, csr_pem: bytes, token: str) -> bytes:
        """POST /enroll: issue the first certificate for an identity (or the next one after a revocation)."""
        csr = self._check_request(csr_pem, token)
        if store.has_certificate(csr["identity"], self.issued_dir):
            raise Conflict(f"{csr['identity']!r} is already enrolled; use /renew after it expires")
        return self._sign_certificate(csr["identity"], csr["rsa_pub"])

    def renew_certificate(self, csr_pem: bytes, token: str) -> bytes:
        """POST /renew: issue a new certificate, only if the stored one has expired.

        The CSR may carry a new public key. A still-valid certificate is refused with 409.
        """
        csr = self._check_request(csr_pem, token)
        identity = csr["identity"]
        try:
            previous = x509_codec.parse_certificate(store.get_certificate(identity, self.issued_dir))
        except KeyError:
            raise NotFound(f"no previous certificate for {identity!r}; use /enroll") from None
        if previous["not_after"] > self.clock():
            raise Conflict(f"certificate for {identity!r} has not expired yet")
        self._note("INFO", "renewing expired certificate for %r", identity)
        return self._sign_certificate(identity, csr["rsa_pub"])

    def get_certificate(self, identity: str) -> bytes:
        """GET /certificate/<identity>: return the stored certificate (404 unknown, 410 expired)."""
        try:
            cert_pem = store.get_certificate(identity, self.issued_dir)
        except KeyError:
            if any(entry["identity"] == identity for entry in self.revoked()):
                raise Gone(f"certificate for {identity!r} was revoked", reason="revoked") from None
            raise NotFound(f"no certificate for {identity!r}") from None
        if x509_codec.parse_certificate(cert_pem)["not_after"] <= self.clock():
            raise Gone(f"certificate for {identity!r} has expired", reason="expired")
        return cert_pem

    # ------------------------------------------------------------ administration (CA web page)

    def revoke(self, identity: str, reason: str = "unspecified") -> dict:
        """Revoke the current certificate of `identity`.

        The certificate is removed from the store and added to the revocation list, so GET
        /certificate/<identity> answers 410 (revoked) and no peer will trust it again. Its public key
        can never be certified again: the instance must generate a new key pair and enroll.
        """
        if reason not in REVOCATION_REASONS:
            raise BadRequest(f"unknown revocation reason {reason!r}")
        try:
            cert_pem = store.get_certificate(identity, self.issued_dir)
        except KeyError:
            raise NotFound(f"no current certificate for {identity!r}") from None
        cert = x509_codec.parse_certificate(cert_pem)
        entry = {
            "identity": identity,
            "serial": str(cert["serial"]),
            "revoked_at": self.clock().replace(microsecond=0).isoformat(),
            "reason": reason,
            "not_after": cert["not_after"].isoformat(),
            "key_id": _modulus_id(cert["rsa_pub"]),
        }
        archive = self.data_dir / "revoked"
        archive.mkdir(parents=True, exist_ok=True)
        (archive / f"{identity}-{cert['serial']}.crt").write_bytes(cert_pem)
        entries = self.revoked() + [entry]
        self.revoked_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        store.delete_certificate(identity, self.issued_dir)
        self._note("WARNING", "certificate of %r revoked (serial %s, reason %s)", identity, cert["serial"], reason)
        return entry

    def reissue(self, identity: str) -> bytes:
        """Renew from the admin page: sign a new certificate for the same public key, valid from now.

        No CSR is needed because the key does not change and the CA already verified that the
        instance holds it. The instance picks the new certificate up on its next check.
        """
        try:
            current = x509_codec.parse_certificate(store.get_certificate(identity, self.issued_dir))
        except KeyError:
            raise NotFound(f"no current certificate for {identity!r}") from None
        self._note("INFO", "admin renewal for %r (same key, new validity period)", identity)
        return self._sign_certificate(identity, current["rsa_pub"])

    def describe(self, cert_pem: bytes) -> dict:
        """Everything the admin page shows about one certificate."""
        cert = x509_codec.parse_certificate(cert_pem)
        der = x509_codec._unarmor("CERTIFICATE", cert_pem)
        now = self.clock()
        n, e = cert["rsa_pub"]
        return {
            "subject": cert["subject"],
            "issuer": cert["issuer"],
            "serial": str(cert["serial"]),
            "serial_hex": f"{cert['serial']:x}",
            "not_before": cert["not_before"].isoformat(),
            "not_after": cert["not_after"].isoformat(),
            "seconds_left": int((cert["not_after"] - now).total_seconds()),
            "status": "valid" if cert["not_before"] <= now < cert["not_after"] else "expired",
            "key_bits": n.bit_length(),
            "modulus": f"{n:x}",
            "exponent": e,
            "fingerprint": sha256(der).hex(),
            "signature_algorithm": "sha256WithRSAEncryption",
            "signature_ok": rsa_verify(self.pub, cert["tbs"], cert["signature"]),
            "pem": cert_pem.decode("ascii"),
        }

    def overview(self) -> dict:
        """State of the whole CA for the admin page."""
        self._reload_config()
        certificates = [dict(self.describe(pem), identity=identity)
                        for identity, pem in store.list_certificates(self.issued_dir).items()]
        enrolled = {c["identity"] for c in certificates}
        return {
            "root": self.describe(self.root_cert),
            "validity_seconds": self.config.cert_validity_seconds,
            "authorized": sorted(self.config.enrollment_tokens),
            "not_enrolled": sorted(set(self.config.enrollment_tokens) - enrolled),
            "certificates": certificates,
            "revoked": list(reversed(self.revoked())),
            "reasons": list(REVOCATION_REASONS),
            "now": self.clock().isoformat(),
        }


def load_or_create_ca(
    data_dir=DEFAULT_DATA_DIR, config: CAConfig = None, clock=_utcnow, config_path=None
) -> CertificateAuthority:
    """Build the CA object, creating its keys and root certificate on first run."""
    return CertificateAuthority(data_dir, config, clock, config_path).load_or_create()


def issue_certificate(ca: CertificateAuthority, csr_pem: bytes, token: str) -> bytes:
    return ca.issue_certificate(csr_pem, token)


def renew_certificate(ca: CertificateAuthority, csr_pem: bytes, token: str) -> bytes:
    return ca.renew_certificate(csr_pem, token)
