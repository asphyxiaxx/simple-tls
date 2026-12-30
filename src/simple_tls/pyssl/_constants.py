from __future__ import annotations

import enum
import ssl as _ssl
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from simple_tls import tls

ASN1Object = _ssl._ASN1Object
Purpose = _ssl.Purpose
TLSVersion = _ssl.TLSVersion
VerifyFlags = _ssl.VerifyFlags
VerifyMode = _ssl.VerifyMode


class _SSLMethod(enum.IntEnum):
    PROTOCOL_TLSv1 = 3
    PROTOCOL_TLSv1_1 = 4
    PROTOCOL_TLSv1_2 = 5
    PROTOCOL_TLS = 2
    PROTOCOL_TLS_CLIENT = 16
    PROTOCOL_TLS_SERVER = 17


class AlertDescription(enum.IntEnum):
    ALERT_DESCRIPTION_ACCESS_DENIED = 49
    ALERT_DESCRIPTION_BAD_CERTIFICATE = 42
    ALERT_DESCRIPTION_BAD_CERTIFICATE_HASH_VALUE = 114
    ALERT_DESCRIPTION_BAD_CERTIFICATE_STATUS_RESPONSE = 113
    ALERT_DESCRIPTION_BAD_RECORD_MAC = 20
    ALERT_DESCRIPTION_CERTIFICATE_EXPIRED = 45
    ALERT_DESCRIPTION_CERTIFICATE_REVOKED = 44
    ALERT_DESCRIPTION_CERTIFICATE_UNKNOWN = 46
    ALERT_DESCRIPTION_CERTIFICATE_UNOBTAINABLE = 111
    ALERT_DESCRIPTION_CLOSE_NOTIFY = 0
    ALERT_DESCRIPTION_DECODE_ERROR = 50
    ALERT_DESCRIPTION_DECOMPRESSION_FAILURE = 30
    ALERT_DESCRIPTION_DECRYPT_ERROR = 51
    ALERT_DESCRIPTION_ECH_REQUIRED = 121
    ALERT_DESCRIPTION_HANDSHAKE_FAILURE = 40
    ALERT_DESCRIPTION_ILLEGAL_PARAMETER = 47
    ALERT_DESCRIPTION_INSUFFICIENT_SECURITY = 71
    ALERT_DESCRIPTION_INTERNAL_ERROR = 80
    ALERT_DESCRIPTION_NO_RENEGOTIATION = 100
    ALERT_DESCRIPTION_PROTOCOL_VERSION = 70
    ALERT_DESCRIPTION_RECORD_OVERFLOW = 22
    ALERT_DESCRIPTION_UNEXPECTED_MESSAGE = 10
    ALERT_DESCRIPTION_UNKNOWN_CA = 48
    ALERT_DESCRIPTION_UNKNOWN_PSK_IDENTITY = 115
    ALERT_DESCRIPTION_UNRECOGNIZED_NAME = 112
    ALERT_DESCRIPTION_UNSUPPORTED_CERTIFICATE = 43
    ALERT_DESCRIPTION_UNSUPPORTED_EXTENSION = 110
    ALERT_DESCRIPTION_USER_CANCELLED = 90


class SSLErrorNumber(enum.IntEnum):
    SSL_ERROR_EOF = 8
    SSL_ERROR_INVALID_ERROR_CODE = 10
    SSL_ERROR_SSL = 1
    SSL_ERROR_SYSCALL = 5
    SSL_ERROR_WANT_CONNECT = 7
    SSL_ERROR_WANT_READ = 2
    SSL_ERROR_WANT_WRITE = 3
    SSL_ERROR_WANT_X509_LOOKUP = 4
    SSL_ERROR_ZERO_RETURN = 6
    SSL_ERROR_ECH_REJECTED = -1


class Options(enum.IntFlag):
    OP_NO_SSLv2 = 0
    OP_NO_SSLv3 = 0
    OP_NO_TLSv1 = 67108864
    OP_NO_TLSv1_1 = 268435456
    OP_NO_TLSv1_2 = 134217728
    OP_NO_TLSv1_3 = 536870912
    OP_CIPHER_SERVER_PREFERENCE = 0
    OP_SINGLE_DH_USE = 0
    OP_SINGLE_ECDH_USE = 0
    OP_NO_COMPRESSION = 0
    OP_NO_TICKET = 16384
    OP_NO_RENEGOTIATION = 0
    OP_ENABLE_MIDDLEBOX_COMPAT = 1048576
    OP_LEGACY_SERVER_CONNECT = 4
    OP_IGNORE_UNEXPECTED_EOF = 128
    OP_ECH_GREASE = 137438953472
    OP_ALL = (
        OP_ENABLE_MIDDLEBOX_COMPAT
        | OP_NO_COMPRESSION
        | OP_NO_RENEGOTIATION
        | OP_LEGACY_SERVER_CONNECT
        | OP_NO_SSLv2
        | OP_NO_SSLv3
        | OP_SINGLE_DH_USE
        | OP_SINGLE_ECDH_USE
    )


class ECHStatus(enum.IntEnum):
    ECH_STATUS_SUCCESS = 1
    ECH_STATUS_FAILED_ECH = -105
    ECH_STATUS_NOT_TRIED = -101
    ECH_STATUS_NOT_CONFIGURED = -103
    ECH_STATUS_GREASE = 2
    ECH_STATUS_FAILED = 0


# Alert Description
# fmt: off
# ruff: disable[E501]
ALERT_DESCRIPTION_HANDSHAKE_FAILURE: Final = AlertDescription.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
ALERT_DESCRIPTION_INTERNAL_ERROR: Final = AlertDescription.ALERT_DESCRIPTION_INTERNAL_ERROR
ALERT_DESCRIPTION_ACCESS_DENIED: Final = AlertDescription.ALERT_DESCRIPTION_ACCESS_DENIED
ALERT_DESCRIPTION_BAD_CERTIFICATE: Final = AlertDescription.ALERT_DESCRIPTION_BAD_CERTIFICATE
ALERT_DESCRIPTION_BAD_CERTIFICATE_HASH_VALUE: Final = AlertDescription.ALERT_DESCRIPTION_BAD_CERTIFICATE_HASH_VALUE
ALERT_DESCRIPTION_BAD_CERTIFICATE_STATUS_RESPONSE: Final = AlertDescription.ALERT_DESCRIPTION_BAD_CERTIFICATE_STATUS_RESPONSE
ALERT_DESCRIPTION_BAD_RECORD_MAC: Final = AlertDescription.ALERT_DESCRIPTION_BAD_RECORD_MAC
ALERT_DESCRIPTION_CERTIFICATE_EXPIRED: Final = AlertDescription.ALERT_DESCRIPTION_CERTIFICATE_EXPIRED
ALERT_DESCRIPTION_CERTIFICATE_REVOKED: Final = AlertDescription.ALERT_DESCRIPTION_CERTIFICATE_REVOKED
ALERT_DESCRIPTION_CERTIFICATE_UNKNOWN: Final = AlertDescription.ALERT_DESCRIPTION_CERTIFICATE_UNKNOWN
ALERT_DESCRIPTION_CERTIFICATE_UNOBTAINABLE: Final = AlertDescription.ALERT_DESCRIPTION_CERTIFICATE_UNOBTAINABLE
ALERT_DESCRIPTION_CLOSE_NOTIFY: Final = AlertDescription.ALERT_DESCRIPTION_CLOSE_NOTIFY
ALERT_DESCRIPTION_DECODE_ERROR: Final = AlertDescription.ALERT_DESCRIPTION_DECODE_ERROR
ALERT_DESCRIPTION_DECOMPRESSION_FAILURE: Final = AlertDescription.ALERT_DESCRIPTION_DECOMPRESSION_FAILURE
ALERT_DESCRIPTION_DECRYPT_ERROR: Final = AlertDescription.ALERT_DESCRIPTION_DECRYPT_ERROR
ALERT_DESCRIPTION_ECH_REQUIRED: Final = AlertDescription.ALERT_DESCRIPTION_ECH_REQUIRED
ALERT_DESCRIPTION_ILLEGAL_PARAMETER: Final = AlertDescription.ALERT_DESCRIPTION_ILLEGAL_PARAMETER
ALERT_DESCRIPTION_INSUFFICIENT_SECURITY: Final = AlertDescription.ALERT_DESCRIPTION_INSUFFICIENT_SECURITY
ALERT_DESCRIPTION_NO_RENEGOTIATION: Final = AlertDescription.ALERT_DESCRIPTION_NO_RENEGOTIATION
ALERT_DESCRIPTION_PROTOCOL_VERSION: Final = AlertDescription.ALERT_DESCRIPTION_PROTOCOL_VERSION
ALERT_DESCRIPTION_RECORD_OVERFLOW: Final = AlertDescription.ALERT_DESCRIPTION_RECORD_OVERFLOW
ALERT_DESCRIPTION_UNEXPECTED_MESSAGE: Final = AlertDescription.ALERT_DESCRIPTION_UNEXPECTED_MESSAGE
ALERT_DESCRIPTION_UNKNOWN_CA: Final = AlertDescription.ALERT_DESCRIPTION_UNKNOWN_CA
ALERT_DESCRIPTION_UNKNOWN_PSK_IDENTITY: Final = AlertDescription.ALERT_DESCRIPTION_UNKNOWN_PSK_IDENTITY
ALERT_DESCRIPTION_UNRECOGNIZED_NAME: Final = AlertDescription.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
ALERT_DESCRIPTION_UNSUPPORTED_CERTIFICATE: Final = AlertDescription.ALERT_DESCRIPTION_UNSUPPORTED_CERTIFICATE
ALERT_DESCRIPTION_UNSUPPORTED_EXTENSION: Final = AlertDescription.ALERT_DESCRIPTION_UNSUPPORTED_EXTENSION
ALERT_DESCRIPTION_USER_CANCELLED: Final = AlertDescription.ALERT_DESCRIPTION_USER_CANCELLED
# fmt: on
# ruff: enable[E501]


# feature support
HAS_SNI: Final[bool] = True
HAS_ALPN: Final[bool] = True
HAS_ECDH: Final[bool] = True
HAS_ECH: Final[bool] = True
HAS_PSK: Final[bool] = False
HAS_PSK_TLS13: Final[bool] = False
HAS_NEVER_CHECK_COMMON_NAME: Final[bool] = False
HAS_PHA: Final[bool] = False
HAS_TLSv1_2: Final[bool] = True
HAS_TLSv1_3: Final[bool] = True
CHANNEL_BINDING_TYPES: Final[list[str]] = []


# Verify Mode
CERT_NONE: Final = VerifyMode.CERT_NONE
CERT_OPTIONAL: Final = VerifyMode.CERT_OPTIONAL
CERT_REQUIRED: Final = VerifyMode.CERT_REQUIRED


# ECH status
ECH_STATUS_SUCCESS: Final = ECHStatus.ECH_STATUS_SUCCESS
ECH_STATUS_FAILED_ECH: Final = ECHStatus.ECH_STATUS_FAILED_ECH
ECH_STATUS_NOT_TRIED: Final = ECHStatus.ECH_STATUS_NOT_TRIED
ECH_STATUS_NOT_CONFIGURED: Final = ECHStatus.ECH_STATUS_NOT_CONFIGURED
ECH_STATUS_GREASE: Final = ECHStatus.ECH_STATUS_GREASE
ECH_STATUS_FAILED: Final = ECHStatus.ECH_STATUS_FAILED


# Options
OP_ALL: Final = Options.OP_ALL
OP_CIPHER_SERVER_PREFERENCE: Final = Options.OP_CIPHER_SERVER_PREFERENCE
OP_NO_COMPRESSION: Final = Options.OP_NO_COMPRESSION
OP_SINGLE_DH_USE: Final = Options.OP_SINGLE_DH_USE
OP_SINGLE_ECDH_USE: Final = Options.OP_SINGLE_ECDH_USE
OP_ENABLE_MIDDLEBOX_COMPAT: Final = Options.OP_ENABLE_MIDDLEBOX_COMPAT
OP_LEGACY_SERVER_CONNECT: Final = Options.OP_LEGACY_SERVER_CONNECT
OP_NO_RENEGOTIATION: Final = Options.OP_NO_RENEGOTIATION
OP_ECH_GREASE: Final = Options.OP_ECH_GREASE
OP_NO_TICKET: Final = Options.OP_NO_TICKET
OP_NO_SSLv2: Final = Options.OP_NO_SSLv2
OP_NO_SSLv3: Final = Options.OP_NO_SSLv3
OP_NO_TLSv1: Final = Options.OP_NO_TLSv1
OP_NO_TLSv1_1: Final = Options.OP_NO_TLSv1_1
OP_NO_TLSv1_2: Final = Options.OP_NO_TLSv1_2
OP_NO_TLSv1_3: Final = Options.OP_NO_TLSv1_3


# Protocol
PROTOCOL_TLS: Final = _SSLMethod.PROTOCOL_TLS
PROTOCOL_TLS_CLIENT: Final = _SSLMethod.PROTOCOL_TLS_CLIENT
PROTOCOL_TLS_SERVER: Final = _SSLMethod.PROTOCOL_TLS_SERVER
PROTOCOL_TLSv1: Final = _SSLMethod.PROTOCOL_TLSv1
PROTOCOL_TLSv1_1: Final = _SSLMethod.PROTOCOL_TLSv1_1
PROTOCOL_TLSv1_2: Final = _SSLMethod.PROTOCOL_TLSv1_2


# SSL Error codes
SSL_ERROR_EOF: Final = SSLErrorNumber.SSL_ERROR_EOF
SSL_ERROR_WANT_READ: Final = SSLErrorNumber.SSL_ERROR_WANT_READ
SSL_ERROR_WANT_WRITE: Final = SSLErrorNumber.SSL_ERROR_WANT_WRITE
SSL_ERROR_ZERO_RETURN: Final = SSLErrorNumber.SSL_ERROR_ZERO_RETURN
SSL_ERROR_SYSCALL: Final = SSLErrorNumber.SSL_ERROR_SYSCALL
SSL_ERROR_ECH_REJECTED: Final = SSLErrorNumber.SSL_ERROR_ECH_REJECTED


# PEM
PEM_FOOTER: Final = _ssl.PEM_FOOTER
PEM_HEADER: Final = _ssl.PEM_HEADER


# certificate file types
ENCODING_PEM: Final = 1
ENCODING_DER: Final = 2


@dataclass(frozen=True)
class _Group:
    name: str
    group: tls.NamedGroup
    ecdh_curve_name: str | None = None
    alias_name: str | None = None


class Group(enum.Enum):
    SECP256R1 = ("secp256r1", tls.NamedGroup.SECP256R1, "prime256v1", "P-256")
    SECP384R1 = ("secp384r1", tls.NamedGroup.SECP384R1, "secp384r1", "P-384")
    SECP521R1 = ("secp521r1", tls.NamedGroup.SECP521R1, "secp521r1", "P-521")
    X25519 = ("X25519", tls.NamedGroup.X25519)
    X448 = ("X448", tls.NamedGroup.X448)
    FFDHE2048 = ("ffdhe2048", tls.NamedGroup.FFDHE2048)
    FFDHE3072 = ("ffdhe3072", tls.NamedGroup.FFDHE3072)
    FFDHE4096 = ("ffdhe4096", tls.NamedGroup.FFDHE4096)
    FFDHE6144 = ("ffdhe6144", tls.NamedGroup.FFDHE6144)
    FFDHE8192 = ("ffdhe8192", tls.NamedGroup.FFDHE8192)
    X25519MLKEM768 = ("X25519MLKEM768", tls.NamedGroup.X25519MLKEM768)
    SECP256R1MLKEM768 = ("SecP256r1MLKEM768", tls.NamedGroup.SECP256R1MLKEM768)
    SECP384R1MLKEM1024 = (
        "SecP384r1MLKEM1024",
        tls.NamedGroup.SECP384R1MLKEM1024,
    )

    def __init__(
        self,
        name: str,
        group: tls.NamedGroup,
        ecdh_curve_name: str | None = None,
        alias_name: str | None = None,
    ) -> None:
        self._name = name
        self._group = group
        self._ecdh_curve_name = ecdh_curve_name
        self._alias_name = alias_name

    @classmethod
    def iter(cls) -> Iterator[Group]:
        return iter(cls)  # type: ignore

    @classmethod
    def from_group_name(cls, name: str) -> Group:
        needle = name.casefold()
        for member in cls.iter():
            if any(
                c is not None and c.casefold() == needle
                for c in (
                    member.name,
                    member.ecdh_curve_name,
                    member.alias_name,
                )
            ):
                return member
        raise ValueError("unrecognized group")

    @classmethod
    def from_curve_name(cls, name: str) -> Group:
        needle = name.casefold()
        for member in cls.iter():
            if (
                member.ecdh_curve_name is not None
                and member.ecdh_curve_name.casefold() == needle
            ):
                return member
        raise ValueError("unrecognized group")

    @classmethod
    def from_group_id(cls, id: int) -> Group:
        for member in cls.iter():
            if member.group == id:
                return member
        raise ValueError("unrecognized group")

    def __hash__(self) -> int:
        return hash(self.group)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Group):
            return self.group == other.group
        return self.group == other

    @property
    def minimum_version(self) -> int:
        return self.group.minimum_version

    @property
    def maximum_version(self) -> int:
        return self.group.maximum_version

    @property
    def group(self) -> tls.NamedGroup:
        return self._group

    @property
    def group_name(self) -> str:
        return self._name

    @property
    def ecdh_curve_name(self) -> str | None:
        return self._ecdh_curve_name

    @property
    def alias_name(self) -> str | None:
        return self._alias_name
