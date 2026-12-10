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

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from simple_tls.crypto import hpke, pem
from simple_tls.crypto.verification import Store
from simple_tls.tls.constants import (
    CertificateCompression,
    CipherSuite,
    NamedGroup,
    SignatureScheme,
    TLSVersion,
)
from simple_tls.tls.enums import Protocol, VerifyMode
from simple_tls.tls.extensions import ECHConfig
from simple_tls.tls.key import (
    BasePrivateKey,
    load_certificate_public_key,
    map_private_key,
)
from simple_tls.tls.keyexchange import DHParameters
from simple_tls.tls.session import TicketAEAD, TLSSession
from simple_tls.tls.utils import Buffer, StrOrBytesPath


def load_pem_private_key(data: Buffer, password: bytes | None) -> Any:
    key: Any
    if b"-----BEGIN OPENSSH PRIVATE KEY-----" in data:
        key = serialization.load_ssh_private_key(data, password)  # type: ignore
    else:
        key = serialization.load_pem_private_key(data, password)  # type: ignore
    return key


@dataclass(frozen=True)
class Credential:
    """Represents a TLS identity consisting of a private key and its associated
    certificate chain."""

    private_key: BasePrivateKey
    certificate: x509.Certificate
    certificate_chain: Sequence[x509.Certificate]

    def __post_init__(self) -> None:
        public_key = load_certificate_public_key(self.certificate)
        if public_key != self.private_key.public_key():
            raise ValueError(
                "private key does not match certificate public key"
            )

    @classmethod
    def from_pem(
        cls,
        certificate_pem: Buffer,
        private_key_pem: Buffer,
        password: bytes | None = None,
    ) -> Credential:
        certificates = x509.load_pem_x509_certificates(certificate_pem)  # type: ignore
        if not certificates:
            raise ValueError("no certificates found in certfile")

        certificate = certificates[0]
        certificate_chain = tuple(certificates[1:])
        private_key = load_pem_private_key(private_key_pem, password)

        return cls(
            private_key=map_private_key(private_key),
            certificate=certificate,
            certificate_chain=certificate_chain,
        )

    @classmethod
    def from_pem_file(
        cls,
        certificate_file: StrOrBytesPath,
        private_key_file: StrOrBytesPath | None = None,
        password: bytes | None = None,
    ) -> Credential:
        """Loads TLS credential from PEM certificate and private key files."""

        with open(certificate_file, "rb") as fp:
            cert_pem = fp.read()

        key_pem = cert_pem
        if private_key_file is not None:
            with open(private_key_file, "rb") as fp:
                key_pem = fp.read()

        return cls.from_pem(cert_pem, key_pem, password)


@dataclass(frozen=True)
class ECHKey:
    """Represents a single ECH configuration profile on the server."""

    ech_config: ECHConfig
    private_key: hpke.PrivateKeyTypes
    is_retry_config: bool

    def __post_init__(self) -> None:
        if not isinstance(self.private_key, hpke.PrivateKeyTypes):  # type: ignore
            raise ValueError("unsupported private key type for HPKE")
        kem = hpke.KEM.from_id(self.ech_config.kem_id)
        public_key = kem.decode_public_key(self.ech_config.public_key)
        if self.private_key.public_key() != public_key:
            raise ValueError(
                "private key does not match ech_config public key"
            )

    @classmethod
    def from_pem(
        cls,
        ech_config_pem: Buffer,
        private_key_pem: Buffer,
        password: bytes | None = None,
        *,
        is_retry_config: bool = True,
    ) -> ECHKey:
        pos = 0
        data_len = len(ech_config_pem)

        while pos < data_len:
            result = pem.decode(ech_config_pem, pos=pos)
            if result.marker == b"ECHCONFIG":
                ech_list_bytes = result.data
                break
            pos = result.endpos
        else:
            raise ValueError("missing 'ECHCONFIG' marker")

        if len(ech_list_bytes) < 2:
            raise ValueError("invalid ECHConfigList data")

        entries_length = int.from_bytes(ech_list_bytes[:2], "big")
        entries_bytes = ech_list_bytes[2:]

        if entries_length != len(entries_bytes):
            raise ValueError("invalid ECHConfigList length")

        ech_config = ECHConfig.from_bytes(entries_bytes)
        private_key = load_pem_private_key(private_key_pem, password)

        return cls(
            ech_config=ech_config,
            private_key=private_key,
            is_retry_config=is_retry_config,
        )

    @classmethod
    def from_pem_file(
        cls,
        ech_config_file: StrOrBytesPath,
        private_key_file: StrOrBytesPath | None = None,
        password: bytes | None = None,
    ) -> ECHKey:
        with open(ech_config_file, "rb") as fp:
            ech_config_pem = fp.read()

        key_pem = ech_config_pem
        if private_key_file is not None:
            with open(private_key_file, "rb") as fp:
                key_pem = fp.read()

        return cls.from_pem(ech_config_pem, key_pem, password)


@dataclass(frozen=True)
class TLSConfiguration:
    is_server: bool = False
    """Whether this configuration is for a TLS server."""

    protocol: Protocol = Protocol.TLS
    """TLS protocol variant to use."""

    minimum_version: int = TLSVersion.TLSv1_2
    """Minimum supported TLS version."""

    maximum_version: int = TLSVersion.TLSv1_3
    """Maximum supported TLS version."""

    middlebox_compat: bool = True
    """Enable TLS 1.3 middlebox compatibility mode."""

    verify_mode: VerifyMode = VerifyMode.CERT_NONE
    """Peer certificate verification policy mode."""

    check_server_name: bool = False
    """Whether to verify that the peer certificate matches `server_name`."""

    castore: Store | None = None
    """Trusted Root Certificate Authority (CA) store used for peer
    verification."""

    credential: Credential | None = None
    """Local TLS certificate identity presented to the peer."""

    cipher_suites: Sequence[CipherSuite] = (
        CipherSuite.TLS_AES_128_GCM_SHA256,
        CipherSuite.TLS_AES_256_GCM_SHA384,
        CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
        CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,
    )
    """List of supported cipher suites in order of preference."""

    supported_groups: Sequence[NamedGroup] | None = (
        NamedGroup.X25519MLKEM768,
        NamedGroup.X25519,
        NamedGroup.SECP256R1,
        NamedGroup.SECP384R1,
    )
    """Supported key exchange groups (ECC / PQ-hybrid curves) in order of
    preference."""

    signature_schemes: Sequence[SignatureScheme] | None = (
        SignatureScheme.ECDSA_SECP256R1_SHA256,
        SignatureScheme.RSA_PSS_RSAE_SHA256,
        SignatureScheme.RSA_PKCS1_SHA256,
        SignatureScheme.ECDSA_SECP384R1_SHA384,
        SignatureScheme.RSA_PSS_RSAE_SHA384,
        SignatureScheme.RSA_PKCS1_SHA384,
        SignatureScheme.RSA_PSS_RSAE_SHA512,
        SignatureScheme.RSA_PKCS1_SHA512,
    )
    """Supported signature and hash algorithms advertised to the peer for
    verifying handshake signatures, listed in order of preference"""

    signing_signature_schemes: Sequence[SignatureScheme] | None = (
        SignatureScheme.ECDSA_SECP256R1_SHA256,
        SignatureScheme.RSA_PSS_RSAE_SHA256,
        SignatureScheme.RSA_PKCS1_SHA256,
        SignatureScheme.ECDSA_SECP384R1_SHA384,
        SignatureScheme.RSA_PSS_RSAE_SHA384,
        SignatureScheme.RSA_PKCS1_SHA384,
        SignatureScheme.RSA_PSS_RSAE_SHA512,
        SignatureScheme.RSA_PKCS1_SHA512,
    )
    """Supported signature and hash algorithms used for local signing
    operations, listed in order of preference."""

    certificate_compressions: Sequence[CertificateCompression] | None = None
    """Supported algorithms for certificate compression"""

    npn_protocols: Sequence[bytes] | None = None
    """Next Protocol Negotiation (NPN) protocol list (legacy)."""

    alpn_protocols: Sequence[bytes] | None = None
    """Application-Layer Protocol Negotiation (ALPN) protocol list in
    preference order."""

    alps: Mapping[bytes, bytes] | None = None
    """Application-Layer Protocol Settings (ALPS) mapped by ALPN protocol name.
    """

    ech_config_list: bytes | None = None
    """Peer encrypted ClientHello (ECH) configuration."""

    ech_keys: Sequence[ECHKey] | None = None
    """Local encrypted ClientHello (ECH) configurations and private keys for
    the server."""

    encrypt_then_mac: bool = False
    """Enable Encrypt-then-MAC extension for block ciphers (RFC 7366)."""

    extended_master_secret: bool = True
    """Enable Extended Master Secret extension (RFC 7627)."""

    early_data: bool = False
    """Enable 0-RTT Early Data support in TLS 1.3."""

    max_early_data_size: int = 0xFFFF
    """Maximum permitted size in bytes for TLS 1.3 early data."""

    post_handshake_auth: bool = False
    """Advertise support for post-handshake client authentication in
    TLS 1.3."""

    client_hello_padding: bool = True
    """Pad ClientHello messages to avoid known middlebox bugs."""

    permute_extensions: bool = True
    """Randomize the order of extensions in ClientHello to combat
    ossification."""

    grease: bool = True
    """Enable GREASE (Generate Random Extensions, RFC 8701)."""

    grease_ech: bool = True
    """Send synthetic GREASE ECH extensions when ECH is not explicitly
    configured."""

    status_request: bool = True
    """Request OCSP stapling during the handshake."""

    signed_certificate_timestamp: bool = True
    """Request Signed Certificate Timestamps (SCTs) for Certificate
    Transparency."""

    legacy_server_connect: bool = False
    """Allow connections to legacy servers that do not support secure
    renegotiation."""

    session: TLSSession | None = None
    """Session object to attempt session resumption during the handshake."""

    server_name: bytes | None = None
    """Target hostname used for Server Name Indication (SNI) and certificate
    verification."""

    dh_parameters: DHParameters | None = None
    """Custom Diffie-Hellman parameters for DHE cipher suites."""

    ticket_aead: TicketAEAD | None = None
    """"""
