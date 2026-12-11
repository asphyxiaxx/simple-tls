# Copyright (c) 2026 The simple-tls Contributors
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

from __future__ import annotations

import enum
from dataclasses import dataclass

TLS11_DOWNGRADE_SENTINEL = b"DOWNGRD\x00"
TLS12_DOWNGRADE_SENTINEL = b"DOWNGRD\x01"
TLS13_HRR_SENTINEL = b"\xcf!\xadt\xe5\x9aa\x11\xbe\x1d\x8c\x02\x1ee\xb8\x91\xc2\xa2\x11\x16z\xbb\x8c^\x07\x9e\t\xe2\xc8\xa83\x9c"  # noqa: E501

TLS13_CLIENT_CONTEXT_STRING = b"TLS 1.3, client CertificateVerify"
TLS13_SERVER_CONTEXT_STRING = b"TLS 1.3, server CertificateVerify"

GREASES = (
    0x0A0A,
    0x1A1A,
    0x2A2A,
    0x3A3A,
    0x4A4A,
    0x5A5A,
    0x6A6A,
    0x7A7A,
    0x8A8A,
    0x9A9A,
    0xAAAA,
    0xBABA,
    0xCACA,
    0xDADA,
    0xEAEA,
    0xFAFA,
)


def _sigscheme(hash_algorithm: int, signature_algorithm: int) -> int:
    return (hash_algorithm << 8) | signature_algorithm


class Symmetric(enum.IntEnum):
    NULL = enum.auto()
    RC4_128 = enum.auto()
    TRIPLE_DES_EDE_CBC = enum.auto()
    AES_128_CBC = enum.auto()
    AES_256_CBC = enum.auto()
    AES_128_GCM = enum.auto()
    AES_256_GCM = enum.auto()
    CHACHA20_POLY1305 = enum.auto()
    CHACHA20_DRAFT_00 = enum.auto()
    AES_128_CCM = enum.auto()
    AES_256_CCM = enum.auto()
    AES_128_CCM_8 = enum.auto()
    AES_256_CCM_8 = enum.auto()


class KeyExchange(enum.IntEnum):
    RSA = enum.auto()
    DHE = enum.auto()
    ECDHE = enum.auto()
    ECDHE_MLKEM = enum.auto()
    NONE = enum.auto()


class Authentication(enum.IntEnum):
    RSA = enum.auto()
    DSS = enum.auto()
    ECDSA = enum.auto()
    ANON = enum.auto()
    NONE = enum.auto()


# TLS constants


class TLSEnum(enum.IntEnum):
    """
    Base class
    """


class Compression(TLSEnum):
    NULL = 0


class TLSVersion(TLSEnum):
    TLSv1 = 769
    TLSv1_1 = 770
    TLSv1_2 = 771
    TLSv1_3 = 772
    DTLSv1 = 0xFEFF
    DTLSv1_2 = 0xFEFD
    DTLSv1_3 = 0xFE37


class ContentType(TLSEnum):
    CHANGE_CIPHER_SPEC = 0x14
    ALERT = 0x15
    HANDSHAKE = 0x16
    APPLICATION_DATA = 0x17

    # pseudo content types
    HEADER = 0x100
    INNER_CONTENT_TYPE = 0x101


class HandshakeType(TLSEnum):
    HELLO_REQUEST = 0
    CLIENT_HELLO = 1
    SERVER_HELLO = 2
    NEWSESSION_TICKET = 4
    END_OF_EARLY_DATA = 5
    HELLO_RETRY_REQUEST = 6
    ENCRYPTED_EXTENSIONS = 8
    CERTIFICATE = 11
    SERVER_KEY_EXCHANGE = 12
    CERTIFICATE_REQUEST = 13
    SERVER_HELLO_DONE = 14
    CERTIFICATE_VERIFY = 15
    CLIENT_KEY_EXCHANGE = 16
    FINISHED = 20
    CERTIFICATE_STATUS = 22
    KEY_UPDATE = 24
    COMPRESSED_CERTIFICATE = 25
    NEXT_PROTO = 67
    MESSAGE_HASH = 254
    CHANGE_CIPHER_SPEC = 0x0101


class ExtensionType(TLSEnum):
    SERVER_NAME = 0
    STATUS_REQUEST = 5
    SUPPORTED_GROUPS = 10
    EC_POINT_FORMATS = 11
    SIGNATURE_ALGORITHMS = 13
    ALPN = 16
    SIGNED_CERTIFICATE_TIMESTAMP = 18
    CLIENT_HELLO_PADDING = 21
    ENCRYPT_THEN_MAC = 22
    EXTENDED_MAIN_SECRET = 23
    COMPRESS_CERTIFICATE = 27
    SESSION_TICKET = 35

    # TLSv1.3 specific
    PRE_SHARED_KEY = 41
    EARLY_DATA = 42
    SUPPORTED_VERSIONS = 43
    COOKIE = 44
    PSK_KEY_EXCHANGE_MODES = 45
    POST_HANDSHAKE_AUTH = 49
    KEY_SHARE = 51

    # draft
    SUPPORTS_NPN = 0x3374
    APPLICATION_SETTINGS = 0x44CD
    ECH_OUTER_EXTENSIONS = 0xFD00
    ENCRYPTED_CLIENT_HELLO = 0xFE0D
    RENEGOTIATION_INFO = 0xFF01


class AlertLevel(TLSEnum):
    WARNING = 1
    FATAL = 2


class AlertDescription(TLSEnum):
    ACCESS_DENIED = 49
    BAD_CERTIFICATE = 42
    BAD_CERTIFICATE_HASH_VALUE = 114
    BAD_CERTIFICATE_STATUS_RESPONSE = 113
    BAD_RECORD_MAC = 20
    CERTIFICATE_EXPIRED = 45
    CERTIFICATE_REQUIRED = 116
    CERTIFICATE_REVOKED = 44
    CERTIFICATE_UNKNOWN = 46
    CERTIFICATE_UNOBTAINABLE = 111
    CLOSE_NOTIFY = 0
    DECODE_ERROR = 50
    DECOMPRESSION_FAILURE = 30
    DECRYPT_ERROR = 51
    DECRYPTION_FAILED = 21
    ECH_REQUIRED = 121
    HANDSHAKE_FAILURE = 40
    ILLEGAL_PARAMETER = 47
    INAPPROPRIATE_FALLBACK = 86
    INSUFFICIENT_SECURITY = 71
    INTERNAL_ERROR = 80
    MISSING_EXTENSION = 109
    NO_APPLICATION_PROTOCOL = 120
    NO_CERTIFICATE = 41
    NO_RENEGOTIATION = 100
    PROTOCOL_VERSION = 70
    RECORD_OVERFLOW = 22
    UNEXPECTED_MESSAGE = 10
    UNKNOWN_CA = 48
    UNKNOWN_PSK_IDENTITY = 115
    UNRECOGNIZED_NAME = 112
    UNSUPPORTED_CERTIFICATE = 43
    UNSUPPORTED_EXTENSION = 110
    USER_CANCELLED = 90


class ClientCertificateType(TLSEnum):
    RSA_SIGN = 1
    DSS_SIGN = 2
    RSA_FIXED_DH = 3
    DSS_FIXED_DH = 4

    # RFC 8422
    ECDSA_SIGN = 64
    RSA_FIXED_ECDH = 65
    ECDSA_FIXED_ECDH = 66


class CertificateStatusType(TLSEnum):
    OCSP = 1


class CertificateCompression(TLSEnum):
    """
    See RFC 8879.
    """

    ZLIB = 1
    BROTLI = 2
    ZSTD = 3


class ECCurveType(TLSEnum):
    """
    See RFC4492.
    """

    EXPLICIT_PRIME = 1
    EXPLICIT_CHAR2 = 2
    NAMED_CURVE = 3


class ECPointFormat(TLSEnum):
    """
    See RFC4492.
    """

    UNCOMPRESSED = 0
    ASNIX962_COMPRESSED_PRIME = 1
    ASN1X962_COMPRESSED_CHAR2 = 2


class NameType(TLSEnum):
    HOSTNAME = 0


class HashAlgorithm(TLSEnum):
    NONE = 0
    MD5 = 1
    SHA1 = 2
    SHA224 = 3
    SHA256 = 4
    SHA384 = 5
    SHA512 = 6

    # RFC 8422
    INTRINSIC = 8


class SignatureAlgorithm(TLSEnum):
    ANONYMOUS = 0
    RSA = 1
    DSA = 2
    ECDSA = 3

    # RFC 8422
    ED25519 = 7
    ED448 = 8

    # RFC 8446 / RFC 8447
    RSA_PSS_RSAE_SHA256 = 4
    RSA_PSS_RSAE_SHA384 = 5
    RSA_PSS_RSAE_SHA512 = 6
    RSA_PSS_PSS_SHA256 = 9
    RSA_PSS_PSS_SHA384 = 10
    RSA_PSS_PSS_SHA512 = 11


class PSKKeyExchangeMode(TLSEnum):
    """
    See RFC 8446.
    """

    PSK_KE = 0
    PSK_DHE_KE = 1


class KeyUpdateMessageType(TLSEnum):
    """
    See RFC 8446.
    """

    UPDATE_NOT_REQUESTED = 0
    UPDATE_REQUESTED = 1


class HpkeKdfId(TLSEnum):
    HKDF_SHA256 = 0x0001
    HKDF_SHA384 = 0x0002
    HKDF_SHA512 = 0x0003


class HpkeAeadId(TLSEnum):
    AES_128_GCM = 0x0001
    AES_256_GCM = 0x0002
    CHACHA20_POLY1305 = 0x0003


class HpkeKemId(TLSEnum):
    DHKEM_P256_HKDF_SHA256 = 0x0010
    DHKEM_P384_HKDF_SHA384 = 0x0011
    DHKEM_P512_HKDF_SHA512 = 0x0012
    DHKEM_X25519_HKDF_SHA256 = 0x0020


class ECHClientHelloType(TLSEnum):
    OUTER = 0
    INNER = 1


class SignatureScheme(TLSEnum):
    # ruff: disable[E501]
    # fmt: off

    # RSA legacy
    RSA_MD5 = _sigscheme(HashAlgorithm.MD5, SignatureAlgorithm.RSA)

    # RSA-PKCS1
    RSA_PKCS1_SHA1 = _sigscheme(HashAlgorithm.SHA1, SignatureAlgorithm.RSA)
    RSA_PKCS1_SHA224 = _sigscheme(HashAlgorithm.SHA224, SignatureAlgorithm.RSA)
    RSA_PKCS1_SHA256 = _sigscheme(HashAlgorithm.SHA256, SignatureAlgorithm.RSA)
    RSA_PKCS1_SHA384 = _sigscheme(HashAlgorithm.SHA384, SignatureAlgorithm.RSA)
    RSA_PKCS1_SHA512 = _sigscheme(HashAlgorithm.SHA512, SignatureAlgorithm.RSA)

    # RSA-PSS-RSAE
    RSA_PSS_RSAE_SHA256 = _sigscheme(HashAlgorithm.INTRINSIC, SignatureAlgorithm.RSA_PSS_RSAE_SHA256)
    RSA_PSS_RSAE_SHA384 = _sigscheme(HashAlgorithm.INTRINSIC, SignatureAlgorithm.RSA_PSS_RSAE_SHA384)
    RSA_PSS_RSAE_SHA512 = _sigscheme(HashAlgorithm.INTRINSIC, SignatureAlgorithm.RSA_PSS_RSAE_SHA512)
    RSA_PSS_PSS_SHA256 = _sigscheme(HashAlgorithm.INTRINSIC, SignatureAlgorithm.RSA_PSS_PSS_SHA256)

    # RSA-PSS-PSS
    RSA_PSS_PSS_SHA384 = _sigscheme(HashAlgorithm.INTRINSIC, SignatureAlgorithm.RSA_PSS_PSS_SHA384)
    RSA_PSS_PSS_SHA512 = _sigscheme(HashAlgorithm.INTRINSIC, SignatureAlgorithm.RSA_PSS_PSS_SHA512)

    # DSA
    DSA_SHA1 = _sigscheme(HashAlgorithm.SHA1, SignatureAlgorithm.DSA)
    DSA_SHA224 = _sigscheme(HashAlgorithm.SHA224, SignatureAlgorithm.DSA)
    DSA_SHA256 = _sigscheme(HashAlgorithm.SHA256, SignatureAlgorithm.DSA)
    DSA_SHA384 = _sigscheme(HashAlgorithm.SHA384, SignatureAlgorithm.DSA)
    DSA_SHA512 = _sigscheme(HashAlgorithm.SHA512, SignatureAlgorithm.DSA)

    # ECDSA
    ECDSA_SHA1 = _sigscheme(HashAlgorithm.SHA1, SignatureAlgorithm.ECDSA)
    ECDSA_SHA224 = _sigscheme(HashAlgorithm.SHA224, SignatureAlgorithm.ECDSA)
    ECDSA_SECP256R1_SHA256 = _sigscheme(HashAlgorithm.SHA256, SignatureAlgorithm.ECDSA)
    ECDSA_SECP384R1_SHA384 = _sigscheme(HashAlgorithm.SHA384, SignatureAlgorithm.ECDSA)
    ECDSA_SECP521R1_SHA512 = _sigscheme(HashAlgorithm.SHA512, SignatureAlgorithm.ECDSA)

    # EDDSA
    ED25519 = _sigscheme(HashAlgorithm.INTRINSIC, SignatureAlgorithm.ED25519)
    ED448 = _sigscheme(HashAlgorithm.INTRINSIC, SignatureAlgorithm.ED448)

    # fmt: on
    # ruff: enable[E501]

    @property
    def meta(self) -> _SigScheme:
        return _SIG_SCHEMES[self]

    @property
    def minimum_version(self) -> int:
        return self.meta.minimum_version

    @property
    def maximum_version(self) -> int:
        return self.meta.maximum_version

    @property
    def digest(self) -> HashAlgorithm:
        return self.meta.digest


class NamedGroup(TLSEnum):
    # RFC 4492 / RFC 8422 NIST curves
    SECP192R1 = 19
    SECP224R1 = 21
    SECP256R1 = 23
    SECP384R1 = 24
    SECP521R1 = 25

    # RFC 8422 classical X25519 / X448
    X25519 = 29
    X448 = 30

    # RFC 7919 FFDHE groups
    FFDHE2048 = 256
    FFDHE3072 = 257
    FFDHE4096 = 258
    FFDHE6144 = 259
    FFDHE8192 = 260

    # Post-quantum / hybrid KEM groups
    SECP256R1MLKEM768 = 0x11EB
    X25519MLKEM768 = 0x11EC
    SECP384R1MLKEM1024 = 0x11ED

    @property
    def meta(self) -> _Group:
        return _GROUPS[self]

    @property
    def minimum_version(self) -> int:
        return self.meta.minimum_version

    @property
    def maximum_version(self) -> int:
        return self.meta.maximum_version

    @property
    def kea(self) -> KeyExchange:
        return self.meta.kea


class CipherSuite(TLSEnum):
    # RSA
    TLS_RSA_WITH_NULL_MD5 = 0x0001
    TLS_RSA_WITH_NULL_SHA = 0x0002
    TLS_RSA_WITH_NULL_SHA256 = 0x003B
    TLS_RSA_WITH_RC4_128_MD5 = 0x0004
    TLS_RSA_WITH_RC4_128_SHA = 0x0005
    TLS_RSA_WITH_3DES_EDE_CBC_SHA = 0x000A
    TLS_RSA_WITH_AES_128_CBC_SHA = 0x002F
    TLS_RSA_WITH_AES_256_CBC_SHA = 0x0035
    TLS_RSA_WITH_AES_128_CBC_SHA256 = 0x003C
    TLS_RSA_WITH_AES_256_CBC_SHA256 = 0x003D
    TLS_RSA_WITH_AES_128_CCM = 0xC09C
    TLS_RSA_WITH_AES_256_CCM = 0xC09D
    TLS_RSA_WITH_AES_128_CCM_8 = 0xC0A0
    TLS_RSA_WITH_AES_256_CCM_8 = 0xC0A1
    TLS_RSA_WITH_AES_128_GCM_SHA256 = 0x009C
    TLS_RSA_WITH_AES_256_GCM_SHA384 = 0x009D

    # DHE-DSS
    TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA = 0x0013
    TLS_DHE_DSS_WITH_AES_128_CBC_SHA = 0x0032
    TLS_DHE_DSS_WITH_AES_256_CBC_SHA = 0x0038
    TLS_DHE_DSS_WITH_AES_128_CBC_SHA256 = 0x0040
    TLS_DHE_DSS_WITH_AES_256_CBC_SHA256 = 0x006A
    TLS_DHE_DSS_WITH_AES_128_GCM_SHA256 = 0x00A2
    TLS_DHE_DSS_WITH_AES_256_GCM_SHA384 = 0x00A3

    # DHE-RSA
    TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA = 0x0016
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA = 0x0033
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA = 0x0039
    TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 = 0x0067
    TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 = 0x006B
    TLS_DHE_RSA_WITH_AES_128_CCM = 0xC09E
    TLS_DHE_RSA_WITH_AES_256_CCM = 0xC09F
    TLS_DHE_RSA_WITH_AES_128_CCM_8 = 0xC0A2
    TLS_DHE_RSA_WITH_AES_256_CCM_8 = 0xC0A3
    TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 = 0x009E
    TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 = 0x009F
    TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCAA

    # ECDHE-RSA
    TLS_ECDHE_RSA_WITH_NULL_SHA = 0xC010
    TLS_ECDHE_RSA_WITH_RC4_128_SHA = 0xC011
    TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA = 0xC012
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA = 0xC013
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA = 0xC014
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 = 0xC027
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 = 0xC028
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xC030
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA8

    # ECDHE-ECDSA
    TLS_ECDHE_ECDSA_WITH_NULL_SHA = 0xC006
    TLS_ECDHE_ECDSA_WITH_RC4_128_SHA = 0xC007
    TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA = 0xC008
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA = 0xC009
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA = 0xC00A
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 = 0xC023
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 = 0xC024
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM = 0xC0AC
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM = 0xC0AD
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 = 0xC0AE
    TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 = 0xC0AF
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xC02C
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA9

    # TLSv1.3 AEAD
    TLS_AES_128_GCM_SHA256 = 0x1301
    TLS_AES_256_GCM_SHA384 = 0x1302
    TLS_CHACHA20_POLY1305_SHA256 = 0x1303
    TLS_AES_128_CCM_SHA256 = 0x1304
    TLS_AES_128_CCM_8_SHA256 = 0x1305

    # SCSV
    TLS_FALLBACK_SCSV = 0x5600
    TLS_EMPTY_RENEGOTIATION_INFO_SCSV = 0x00FF

    @property
    def meta(self) -> _Cipher:
        return _CIPHERS[self]

    @property
    def aead(self) -> bool:
        return self.meta.aead

    @property
    def minimum_version(self) -> int:
        return self.meta.minimum_version

    @property
    def maximum_version(self) -> int:
        return self.meta.maximum_version

    @property
    def symmetric(self) -> Symmetric:
        return self.meta.symmetric

    @property
    def digest(self) -> HashAlgorithm | None:
        return self.meta.digest

    @property
    def prf_hash(self) -> HashAlgorithm:
        return self.meta.prf_hash

    @property
    def kea(self) -> KeyExchange:
        return self.meta.kea

    @property
    def auth(self) -> Authentication:
        return self.meta.auth

    @property
    def strength_bits(self) -> int:
        return self.meta.strength_bits

    @property
    def alg_bits(self) -> int:
        return self.meta.alg_bits


# internals


@dataclass(frozen=True)
class _Cipher:
    minimum_version: int
    maximum_version: int
    strength_bits: int
    alg_bits: int
    aead: bool
    symmetric: Symmetric
    digest: HashAlgorithm | None
    prf_hash: HashAlgorithm
    kea: KeyExchange
    auth: Authentication


_CIPHERS: dict[CipherSuite, _Cipher] = {
    CipherSuite.TLS_RSA_WITH_NULL_MD5: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=0,
        alg_bits=0,
        aead=False,
        symmetric=Symmetric.NULL,
        digest=HashAlgorithm.MD5,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_NULL_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=0,
        alg_bits=0,
        aead=False,
        symmetric=Symmetric.NULL,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_NULL_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=0,
        alg_bits=0,
        aead=False,
        symmetric=Symmetric.NULL,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_RC4_128_MD5: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.RC4_128,
        digest=HashAlgorithm.MD5,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_RC4_128_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.RC4_128,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=112,
        alg_bits=168,
        aead=False,
        symmetric=Symmetric.TRIPLE_DES_EDE_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_128_CCM: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_CCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_256_CCM: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_CCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_128_CCM_8: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_CCM_8,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_256_CCM_8: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_CCM_8,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA384,
        kea=KeyExchange.RSA,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=112,
        alg_bits=168,
        aead=False,
        symmetric=Symmetric.TRIPLE_DES_EDE_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.DSS,
    ),
    CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.DSS,
    ),
    CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.DSS,
    ),
    CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.DSS,
    ),
    CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.DSS,
    ),
    CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.DSS,
    ),
    CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA384,
        kea=KeyExchange.DHE,
        auth=Authentication.DSS,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=112,
        alg_bits=168,
        aead=False,
        symmetric=Symmetric.TRIPLE_DES_EDE_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_CCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_CCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_CCM_8,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_CCM_8,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA384,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.CHACHA20_POLY1305,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.DHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=0,
        alg_bits=0,
        aead=False,
        symmetric=Symmetric.NULL,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_RC4_128_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.RC4_128,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=112,
        alg_bits=168,
        aead=False,
        symmetric=Symmetric.TRIPLE_DES_EDE_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA384,
        prf_hash=HashAlgorithm.SHA384,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA384,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.CHACHA20_POLY1305,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.RSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=0,
        alg_bits=0,
        aead=False,
        symmetric=Symmetric.NULL,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.RC4_128,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=112,
        alg_bits=168,
        aead=False,
        symmetric=Symmetric.TRIPLE_DES_EDE_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA1,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.AES_128_CBC,
        digest=HashAlgorithm.SHA256,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=False,
        symmetric=Symmetric.AES_256_CBC,
        digest=HashAlgorithm.SHA384,
        prf_hash=HashAlgorithm.SHA384,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_CCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_CCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_CCM_8,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_CCM_8,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA384,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.CHACHA20_POLY1305,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.ECDHE,
        auth=Authentication.ECDSA,
    ),
    CipherSuite.TLS_FALLBACK_SCSV: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=0,
        alg_bits=0,
        aead=False,
        symmetric=Symmetric.NULL,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.NONE,
        auth=Authentication.NONE,
    ),
    CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV: _Cipher(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        strength_bits=128,
        alg_bits=128,
        aead=False,
        symmetric=Symmetric.NULL,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.NONE,
        auth=Authentication.NONE,
    ),
    CipherSuite.TLS_AES_128_GCM_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.NONE,
        auth=Authentication.NONE,
    ),
    CipherSuite.TLS_AES_256_GCM_SHA384: _Cipher(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.AES_256_GCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA384,
        kea=KeyExchange.NONE,
        auth=Authentication.NONE,
    ),
    CipherSuite.TLS_CHACHA20_POLY1305_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        strength_bits=256,
        alg_bits=256,
        aead=True,
        symmetric=Symmetric.CHACHA20_POLY1305,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.NONE,
        auth=Authentication.NONE,
    ),
    CipherSuite.TLS_AES_128_CCM_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_CCM,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.NONE,
        auth=Authentication.NONE,
    ),
    CipherSuite.TLS_AES_128_CCM_8_SHA256: _Cipher(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        strength_bits=128,
        alg_bits=128,
        aead=True,
        symmetric=Symmetric.AES_128_CCM_8,
        digest=None,
        prf_hash=HashAlgorithm.SHA256,
        kea=KeyExchange.NONE,
        auth=Authentication.NONE,
    ),
}


@dataclass(frozen=True)
class _Group:
    minimum_version: int
    maximum_version: int
    kea: KeyExchange


_GROUPS: dict[NamedGroup, _Group] = {
    # RFC 4492 / RFC 8422 NIST curves
    NamedGroup.SECP192R1: _Group(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        kea=KeyExchange.ECDHE,
    ),
    NamedGroup.SECP224R1: _Group(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        kea=KeyExchange.ECDHE,
    ),
    NamedGroup.SECP256R1: _Group(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.ECDHE,
    ),
    NamedGroup.SECP384R1: _Group(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.ECDHE,
    ),
    NamedGroup.SECP521R1: _Group(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.ECDHE,
    ),
    # RFC 8422 classical X25519 / X448
    NamedGroup.X25519: _Group(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.ECDHE,
    ),
    NamedGroup.X448: _Group(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.ECDHE,
    ),
    # RFC 7919 FFDHE groups
    NamedGroup.FFDHE2048: _Group(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.DHE,
    ),
    NamedGroup.FFDHE3072: _Group(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.DHE,
    ),
    NamedGroup.FFDHE4096: _Group(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.DHE,
    ),
    NamedGroup.FFDHE6144: _Group(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.DHE,
    ),
    NamedGroup.FFDHE8192: _Group(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.DHE,
    ),
    # Post-quantum / hybrid KEM groups
    NamedGroup.SECP256R1MLKEM768: _Group(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.ECDHE_MLKEM,
    ),
    NamedGroup.X25519MLKEM768: _Group(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.ECDHE_MLKEM,
    ),
    NamedGroup.SECP384R1MLKEM1024: _Group(
        minimum_version=TLSVersion.TLSv1_3,
        maximum_version=TLSVersion.TLSv1_3,
        kea=KeyExchange.ECDHE_MLKEM,
    ),
}


@dataclass(frozen=True)
class _SigScheme:
    minimum_version: int
    maximum_version: int
    digest: HashAlgorithm


_SIG_SCHEMES = {
    SignatureScheme.RSA_MD5: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.MD5,
    ),
    SignatureScheme.RSA_PKCS1_SHA1: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA1,
    ),
    SignatureScheme.RSA_PKCS1_SHA224: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA224,
    ),
    SignatureScheme.RSA_PKCS1_SHA256: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA256,
    ),
    SignatureScheme.RSA_PKCS1_SHA384: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA384,
    ),
    SignatureScheme.RSA_PKCS1_SHA512: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA512,
    ),
    SignatureScheme.RSA_PSS_RSAE_SHA256: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA256,
    ),
    SignatureScheme.RSA_PSS_RSAE_SHA384: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA384,
    ),
    SignatureScheme.RSA_PSS_RSAE_SHA512: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA512,
    ),
    SignatureScheme.RSA_PSS_PSS_SHA256: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA256,
    ),
    SignatureScheme.RSA_PSS_PSS_SHA384: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA384,
    ),
    SignatureScheme.RSA_PSS_PSS_SHA512: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA512,
    ),
    SignatureScheme.DSA_SHA1: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA1,
    ),
    SignatureScheme.DSA_SHA224: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA224,
    ),
    SignatureScheme.DSA_SHA256: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA256,
    ),
    SignatureScheme.DSA_SHA384: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA384,
    ),
    SignatureScheme.DSA_SHA512: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA512,
    ),
    SignatureScheme.ECDSA_SHA1: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA1,
    ),
    SignatureScheme.ECDSA_SHA224: _SigScheme(
        minimum_version=TLSVersion.TLSv1,
        maximum_version=TLSVersion.TLSv1_2,
        digest=HashAlgorithm.SHA224,
    ),
    SignatureScheme.ECDSA_SECP256R1_SHA256: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA256,
    ),
    SignatureScheme.ECDSA_SECP384R1_SHA384: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA384,
    ),
    SignatureScheme.ECDSA_SECP521R1_SHA512: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.SHA512,
    ),
    SignatureScheme.ED25519: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.NONE,
    ),
    SignatureScheme.ED448: _SigScheme(
        minimum_version=TLSVersion.TLSv1_2,
        maximum_version=TLSVersion.TLSv1_3,
        digest=HashAlgorithm.NONE,
    ),
}
