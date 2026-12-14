"""Member 4: CA key pair, self-signed root certificate, CSR checks, certificate signing."""

import json
import logging
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ca import store
from ca.config import DEFAULT_DATA_DIR, CAConfig, load_config
from common import x509_codec
from rsa_dh.rsa import rsa_generate_keypair, rsa_sign, rsa_verify

log = logging.getLogger("ca")


class CAError(Exception):
    """A request the CA refuses. `status` is the HTTP code the server answers with."""

    status = 500

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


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


class CertificateAuthority:
    """Holds the CA key pair and root certificate and issues certificates.

    `clock` is injectable so tests can move time forward to expire certificates.
    """

    def __init__(self, data_dir=DEFAULT_DATA_DIR, config: CAConfig = None, clock=_utcnow):
        self.data_dir = Path(data_dir)
        self.config = config if config is not None else load_config()
        self.clock = clock
        self.issued_dir = self.data_dir / "issued"
        self.pub = None       # (n, e)
        self.priv = None      # (n, d), never leaves data/ca/
        self.root_cert = b""  # PEM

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
        n, d = self.priv
        e = self.pub[1]
        self.key_path.write_text(json.dumps({"n": hex(n), "e": hex(e), "d": hex(d)}), encoding="utf-8")

    def _load_key(self) -> None:
        raw = json.loads(self.key_path.read_text(encoding="utf-8"))
        n, e, d = (int(raw[k], 16) for k in ("n", "e", "d"))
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
        )
        return x509_codec.assemble_certificate(tbs, rsa_sign(self.priv, tbs))


def load_or_create_ca(data_dir=DEFAULT_DATA_DIR, config: CAConfig = None, clock=_utcnow) -> CertificateAuthority:
    """Build the CA object, creating its keys and root certificate on first run."""
    return CertificateAuthority(data_dir, config, clock).load_or_create()
