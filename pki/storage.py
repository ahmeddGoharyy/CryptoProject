"""Member 5: local key/cert storage under data/<identity>/. The private key never leaves the instance."""


def load_keypair(identity: str):
    raise NotImplementedError


def save_keypair(identity: str, pub, priv) -> None:
    raise NotImplementedError


def load_certificate(identity: str):
    raise NotImplementedError


def save_certificate(identity: str, cert_pem: bytes) -> None:
    raise NotImplementedError
