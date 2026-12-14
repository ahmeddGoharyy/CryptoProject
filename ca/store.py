"""Member 4: store of issued certificates (data/ca/issued/<identity>.crt)."""


def save_certificate(identity: str, cert_pem: bytes) -> None:
    raise NotImplementedError


def get_certificate(identity: str) -> bytes:
    raise NotImplementedError
