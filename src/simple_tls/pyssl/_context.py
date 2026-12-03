from __future__ import annotations

import ssl as _ssl
import sys
import warnings
from collections.abc import Callable, Iterable, Sequence
from socket import socket
from typing import Any, ClassVar, Literal, overload

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from simple_tls import tls
from simple_tls.crypto.utils import str_to_bytes
from simple_tls.crypto.verification import StoreBuilder

from ._constants import (
    PROTOCOL_TLS,
    PROTOCOL_TLS_CLIENT,
    PROTOCOL_TLS_SERVER,
    Options,
    Purpose,
    TLSVersion,
    VerifyFlags,
    VerifyMode,
)
from ._object import SSLObject
from ._session import SSLSession, TicketAEAD
from ._socket import SSLSocket
from ._utils import (
    PasswordType,
    PeerCertRetDictType,
    PSKClientCbType,
    PSKServerCbType,
    ReadableBuffer,
    SrvnmeCbType,
    StrOrBytesPath,
    get_cipher,
    parse_certificate,
    parse_cipher_string,
)


class SSLContext(_ssl.SSLContext):
    """
    An SSLContext holds various SSL-related configuration options and
    data, such as certificates and possibly a private key.
    """

    _windows_cert_stores = ("CA", "ROOT")

    sslsocket_class: type[SSLSocket] = SSLSocket
    sslobject_class: type[SSLObject] = SSLObject

    def __init__(self, protocol: int = PROTOCOL_TLS_CLIENT) -> None:
        if protocol == PROTOCOL_TLS_CLIENT:
            server_side = False
            verify_mode = VerifyMode.CERT_REQUIRED
            check_hostname = True
            ticket_aead = None
        elif protocol == PROTOCOL_TLS_SERVER:
            server_side = True
            verify_mode = VerifyMode.CERT_NONE
            check_hostname = False
            ticket_aead = TicketAEAD()
        elif protocol == PROTOCOL_TLS:
            raise ValueError("PROTOCOL_TLS is unsupported.")
        else:
            raise ValueError(f"unsupported protocol {protocol}")

        self._protocol: int = protocol
        self._server_side: bool = server_side
        self._minimum_version: TLSVersion = _ssl.TLSVersion.MINIMUM_SUPPORTED
        self._maximum_version: TLSVersion = _ssl.TLSVersion.MAXIMUM_SUPPORTED
        self._options: Options = (
            Options.OP_ENABLE_MIDDLEBOX_COMPAT
            | Options.OP_SINGLE_DH_USE
            | Options.OP_SINGLE_ECDH_USE
            | Options.OP_NO_COMPRESSION
            | Options.OP_NO_RENEGOTIATION
            | Options.OP_NO_SSLv2
            | Options.OP_NO_SSLv3
            | Options.OP_NO_TLSv1
            | Options.OP_NO_TLSv1_1
        )
        self._castore_builder: StoreBuilder = StoreBuilder()
        self._verify_mode: _ssl.VerifyMode = verify_mode
        self._check_hostname: bool = check_hostname
        self._post_handshake_auth: bool = False
        self._credential: tls.Credential | None = None
        self._dh_parameters: tls.DHParameters | None = None
        self._cipher_suites: Sequence[tls.CipherSuite] = (
            tls.TLSConfiguration.cipher_suites
        )
        self._supported_groups: Sequence[tls.NamedGroup] | None = (
            tls.TLSConfiguration.supported_groups
        )
        self._npn_protocols: list[bytes] | None = None
        self._alpn_protocols: list[bytes] | None = None
        self._ticket_aead: TicketAEAD | None = ticket_aead
        self._sni_callback: SrvnmeCbType | None = None

    def wrap_socket(  # type: ignore[override]
        self,
        sock: socket,
        server_side: bool = False,
        do_handshake_on_connect: bool = True,
        suppress_ragged_eofs: bool = True,
        server_hostname: str | bytes | None = None,
        session: SSLSession | None = None,
        peer_ech_configs: Sequence[bytes] | bytes | None = None,
    ) -> SSLSocket:
        return self.sslsocket_class._create(
            sock=sock,
            server_side=server_side,
            do_handshake_on_connect=do_handshake_on_connect,
            suppress_ragged_eofs=suppress_ragged_eofs,
            server_hostname=server_hostname,
            context=self,
            session=session,
            peer_ech_configs=peer_ech_configs,
        )

    def wrap_bio(  # type: ignore[override]
        self,
        incoming: _ssl.MemoryBIO,
        outgoing: _ssl.MemoryBIO,
        server_side: bool = False,
        server_hostname: str | bytes | None = None,
        session: SSLSession | None = None,
        peer_ech_configs: Sequence[bytes] | bytes | None = None,
    ) -> SSLObject:
        return self.sslobject_class._create(
            incoming,
            outgoing,
            server_side=server_side,
            server_hostname=server_hostname,
            session=session,
            context=self,
            peer_ech_configs=peer_ech_configs,
        )

    def get_ciphers(self) -> list[_ssl._Cipher]:
        ciphers = []
        for cipher_suite in self._cipher_suites:
            cipher = get_cipher(cipher_suite)
            if cipher is not None:
                ciphers.append(cipher)
        return ciphers

    def session_stats(self) -> dict[str, int]:
        raise NotImplementedError

    def set_ciphers(self, cipherlist: str) -> None:
        self._cipher_suites = parse_cipher_string(cipherlist)

    def set_npn_protocols(self, npn_protocols: Iterable[str]) -> None:
        out: list[bytes] = []
        for protocol in npn_protocols:
            b = bytes(protocol, "ascii")
            if len(b) == 0 or len(b) > 255:
                raise ValueError("NPN protocols must be 1 to 255 in length")
            out.append(b)
        self._npn_protocols = out

    def set_alpn_protocols(self, alpn_protocols: Iterable[str]) -> None:
        out: list[bytes] = []
        for protocol in alpn_protocols:
            b = bytes(protocol, "ascii")
            if len(b) == 0 or len(b) > 255:
                raise ValueError("NPN protocols must be 1 to 255 in length")
            out.append(b)
        self._alpn_protocols = out

    def set_servername_callback(self, callback: SrvnmeCbType | None) -> None:  # type: ignore
        if callback is None:
            self._sni_callback = None
            return

        if not callable(callback):
            raise TypeError("not a callable object")

        self._sni_callback = callback

    def set_psk_client_callback(
        self, callback: PSKClientCbType | None
    ) -> None:
        raise NotImplementedError

    def set_psk_server_callback(
        self,
        callback: PSKServerCbType | None,
        identity_hint: str | None = None,
    ) -> None:
        raise NotImplementedError

    _ECDH_CURVES: ClassVar[dict[str, tls.NamedGroup]] = {
        "prime256v1": tls.NamedGroup.SECP256R1,
        "secp256r1": tls.NamedGroup.SECP256R1,
        "secp384r1": tls.NamedGroup.SECP384R1,
        "x25519": tls.NamedGroup.X25519,
        "x448": tls.NamedGroup.X448,
        "x25519mlkem768": tls.NamedGroup.X25519MLKEM768,
    }

    def set_ecdh_curve(self, curve: str) -> None:
        groups = []
        for c in curve.split(":"):
            if not c:
                continue
            try:
                group = self._ECDH_CURVES[c]
            except KeyError:
                raise ValueError(
                    f"Unknown elliptic curve name '{c}'"
                ) from None
            else:
                groups.append(group)

        if not groups:
            raise ValueError(f"Unknown elliptic curve name '{curve}'")
        self._supported_groups = groups

    def load_dh_params(self, path: StrOrBytesPath) -> None:
        with open(path, "rb") as fp:
            dh_parameters = tls.load_pem_parameters(fp.read())
        self._dh_parameters = dh_parameters

    def _load_windows_store_certs(
        self, storename: str, purpose: Purpose
    ) -> None:
        if not hasattr(_ssl, "enum_certificates"):
            return

        enum_certificates = _ssl.enum_certificates
        try:
            for cert, encoding, trust in enum_certificates(storename):
                # CA certs are never PKCS#7 encoded
                if encoding == "x509_asn":
                    if trust is False:
                        continue
                    if trust is True or purpose.oid in trust:
                        self.load_verify_locations(cadata=cert)
        except PermissionError:
            warnings.warn(
                "unable to enumerate Windows certificate store",
                stacklevel=2,
            )

    def cert_store_stats(self) -> dict[str, int]:
        certs = self._castore_builder.get_certificates()
        x509_count = 0
        x509_ca_count = 0

        for cert in certs:
            x509_count += 1
            try:
                ba = cert.extensions.get_extension_for_class(
                    x509.BasicConstraints
                ).value
            except x509.ExtensionNotFound:
                continue
            if ba.ca:
                x509_ca_count += 1

        return {"x509": x509_count, "crl": 0, "x509_ca": x509_ca_count}

    @overload
    def get_ca_certs(
        self, binary_form: Literal[False] = False
    ) -> list[PeerCertRetDictType]: ...

    @overload
    def get_ca_certs(self, binary_form: Literal[True]) -> list[bytes]: ...

    @overload
    def get_ca_certs(
        self, binary_form: bool = False
    ) -> list[PeerCertRetDictType] | list[bytes]: ...

    def get_ca_certs(
        self, binary_form: bool = False
    ) -> list[PeerCertRetDictType] | list[bytes]:
        certs = self._castore_builder.get_certificates()
        if not binary_form:
            return [parse_certificate(c) for c in certs]
        return [c.public_bytes(serialization.Encoding.DER) for c in certs]

    def load_cert_chain(
        self,
        certfile: StrOrBytesPath,
        keyfile: StrOrBytesPath | None = None,
        password: PasswordType | None = None,
    ) -> None:
        if callable(password):
            password = password()

        self._credential = tls.Credential.from_certfile(
            certfile=certfile,
            keyfile=keyfile,
            password=str_to_bytes(password),
        )

    def load_verify_locations(
        self,
        cafile: StrOrBytesPath | None = None,
        capath: StrOrBytesPath | None = None,
        cadata: str | ReadableBuffer | None = None,
    ) -> None:
        self._castore_builder.load_locations(cafile, capath)

        if cadata:
            if isinstance(cadata, str):
                cadata = cadata.encode("ascii")
            cert = x509.load_der_x509_certificate(cadata)  # type: ignore
            self._castore_builder.add_certificate(cert)

    def load_default_certs(
        self, purpose: Purpose = Purpose.SERVER_AUTH
    ) -> None:
        if not isinstance(purpose, _ssl._ASN1Object):
            raise TypeError(purpose)
        if sys.platform == "win32":
            for storename in self._windows_cert_stores:
                self._load_windows_store_certs(storename, purpose)
        self.set_default_verify_paths()

    def set_default_verify_paths(self) -> None:
        try:
            import certifi
        except ImportError:
            pass
        else:
            self.load_verify_locations(cafile=certifi.where())

    @property  # type: ignore
    def minimum_version(self) -> TLSVersion:
        return self._minimum_version

    @minimum_version.setter
    def minimum_version(self, value: TLSVersion) -> None:
        self._minimum_version = TLSVersion(value)

    @property  # type: ignore
    def maximum_version(self) -> TLSVersion:
        return self._maximum_version

    @maximum_version.setter
    def maximum_version(self, value: TLSVersion) -> None:
        self._maximum_version = TLSVersion(value)

    @property  # type: ignore
    def options(self) -> Options:
        return self._options

    @options.setter
    def options(self, value: Options) -> None:
        self._options = Options(value)

    @property
    def check_hostname(self) -> bool:
        return self._check_hostname

    @check_hostname.setter
    def check_hostname(self, value: bool) -> None:
        self._check_hostname = value

    @property
    def hostname_checks_common_name(self) -> bool:
        return True

    @hostname_checks_common_name.setter
    def hostname_checks_common_name(self, value: bool) -> None:
        raise NotImplementedError

    @property
    def post_handshake_auth(self) -> bool:
        return self._post_handshake_auth

    @post_handshake_auth.setter
    def post_handshake_auth(self, value: bool) -> None:
        self._post_handshake_auth = value

    @property
    def _msg_callback(self) -> Callable | None:
        return None

    @_msg_callback.setter
    def _msg_callback(self, callback: Callable | None) -> None:
        raise NotImplementedError

    @property
    def protocol(self) -> _ssl._SSLMethod:  # type: ignore
        return _ssl._SSLMethod(self._protocol)

    @property  # type: ignore
    def verify_flags(self) -> VerifyFlags:
        return VerifyFlags.VERIFY_DEFAULT

    @verify_flags.setter
    def verify_flags(self, value: VerifyFlags) -> None:
        raise NotImplementedError

    @property  # type: ignore
    def verify_mode(self) -> VerifyMode:
        return self._verify_mode

    @verify_mode.setter
    def verify_mode(self, value: VerifyMode) -> None:
        self._verify_mode = value

    @staticmethod
    def _get_version(value: TLSVersion) -> tls.TLSVersion | None:
        if value == TLSVersion.MAXIMUM_SUPPORTED:
            return tls.TLSVersion.TLSv1_3
        elif value == TLSVersion.MINIMUM_SUPPORTED:
            return tls.TLSVersion.TLSv1
        try:
            return tls.TLSVersion(value)
        except ValueError:
            return None

    def _config_data(self) -> dict[str, Any]:
        config: dict[str, Any] = {
            "cipher_suites": self._cipher_suites,
            "supported_groups": self._supported_groups,
            "npn_protocols": self._npn_protocols,
            "alpn_protocols": self._alpn_protocols,
            "castore": self._castore_builder.build(),
            "check_server_name": self._check_hostname,
            "credential": self._credential,
            "dh_parameters": self._dh_parameters,
            "post_handshake_auth": self._post_handshake_auth,
        }

        minimum_version = self._get_version(self._minimum_version)
        if minimum_version is not None:
            config["minimum_version"] = minimum_version

        maximum_version = self._get_version(self._maximum_version)
        if maximum_version is not None:
            config["maximum_version"] = maximum_version

        if self._verify_mode == VerifyMode.CERT_NONE:
            config["verify_mode"] = tls.VerifyMode.CERT_NONE
        elif self._verify_mode == VerifyMode.CERT_OPTIONAL:
            config["verify_mode"] = tls.VerifyMode.CERT_OPTIONAL
        elif self._verify_mode == VerifyMode.CERT_REQUIRED:
            config["verify_mode"] = tls.VerifyMode.CERT_REQUIRED
        else:
            raise ValueError(f"Unsupported verify_mode '{self._verify_mode}'")

        if not (self.options & Options.OP_NO_TICKET):
            config["ticket_aead"] = self._ticket_aead

        return config
