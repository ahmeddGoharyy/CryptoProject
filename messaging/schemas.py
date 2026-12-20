# JSON bodies exchanged between instances (/handshake and /message). Binary values are base64 strings.
# "from" is a Python keyword, so the models call the field from_ and map it to the JSON name "from".

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

Kex = Literal["DH", "RSA"]
Mode = Literal["CBC", "CFB"]
# Allowed user names; also stops odd names from reaching file paths.
IDENTITY = r"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}$"
# Upper bound on base64 fields, so a huge request is rejected early.
B64_MAX = 4096


class HandshakeRequest(BaseModel):
    """First handshake message, sent by the initiator."""
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    from_: str = Field(alias="from", pattern=IDENTITY)
    kex: Kex
    mode: Mode
    dh_pub: Optional[str] = Field(default=None, max_length=B64_MAX)
    wrapped_key: Optional[str] = Field(default=None, max_length=B64_MAX)
    signature: str = Field(max_length=B64_MAX)

    @model_validator(mode="after")
    def _key_material_matches_kex(self):
        """DH requests carry g^a, RSA requests carry the wrapped secret, never both."""
        if self.kex == "DH" and (self.dh_pub is None or self.wrapped_key is not None):
            raise ValueError("kex DH needs dh_pub (and no wrapped_key)")
        if self.kex == "RSA" and (self.wrapped_key is None or self.dh_pub is not None):
            raise ValueError("kex RSA needs wrapped_key (and no dh_pub)")
        return self


class DHHandshakeResponse(BaseModel):
    """Responder's answer for DH: its g^b and its signature."""
    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")
    dh_pub: str
    signature: str


class RSAHandshakeResponse(BaseModel):
    """Responder's answer for RSA: an HMAC proving it got the same secret."""
    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")
    confirm: str


class MessageRequest(BaseModel):
    """One encrypted chat message."""
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    from_: str = Field(alias="from", pattern=IDENTITY)
    mode: Mode
    iv: str = Field(max_length=64)
    ciphertext: str = Field(min_length=1, max_length=65536)
    hmac: str = Field(max_length=64)


class MessageResponse(BaseModel):
    status: str = "delivered"
