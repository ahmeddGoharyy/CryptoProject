"""Member 6: Pydantic models for /handshake and /message bodies (Architecture.md 5).

Binary fields (DH values, wrapped keys, signatures, IVs, ciphertexts, tags) are base64 strings.
`from` is a Python keyword, so the models use `from_` with alias "from".
A body that does not fit these models is answered with 400 by the app's validation handler.
"""

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

Kex = Literal["DH", "RSA"]
Mode = Literal["CBC", "CFB"]
IDENTITY = r"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}$"
B64_MAX = 4096  # far above any field we send (a 2048-bit value is 344 base64 characters)


class HandshakeRequest(BaseModel):
    """DH:  {from, kex: "DH",  mode, dh_pub, signature}
    RSA: {from, kex: "RSA", mode, wrapped_key, signature}"""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    from_: str = Field(alias="from", pattern=IDENTITY)
    kex: Kex
    mode: Mode
    dh_pub: Optional[str] = Field(default=None, max_length=B64_MAX)
    wrapped_key: Optional[str] = Field(default=None, max_length=B64_MAX)
    signature: str = Field(max_length=B64_MAX)

    @model_validator(mode="after")
    def _key_material_matches_kex(self):
        if self.kex == "DH" and (self.dh_pub is None or self.wrapped_key is not None):
            raise ValueError("kex DH needs dh_pub (and no wrapped_key)")
        if self.kex == "RSA" and (self.wrapped_key is None or self.dh_pub is not None):
            raise ValueError("kex RSA needs wrapped_key (and no dh_pub)")
        return self


class DHHandshakeResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")
    dh_pub: str
    signature: str


class RSAHandshakeResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")
    confirm: str


class MessageRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    from_: str = Field(alias="from", pattern=IDENTITY)
    mode: Mode
    iv: str = Field(max_length=64)
    ciphertext: str = Field(min_length=1, max_length=65536)
    hmac: str = Field(max_length=64)


class MessageResponse(BaseModel):
    status: str = "delivered"
