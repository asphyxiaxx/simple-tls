from __future__ import annotations

import os
import ssl as _ssl
import sys
import warnings
from collections.abc import Callable, Iterable
from pathlib import Path
from socket import (  # type: ignore
    _GLOBAL_DEFAULT_TIMEOUT,
    create_connection,
    socket,
)
from typing import Any, Literal, overload

from cryptography.hazmat.primitives import serialization

from simple_tls import tls
from simple_tls.crypto.verification import StoreBuilder

from ._connection import SSLConnection
from ._constants import (
    CERT_NONE,
    CERT_REQUIRED,
    PROTOCOL_TLS,
    PROTOCOL_TLS_CLIENT,
    PROTOCOL_TLS_SERVER,
    ASN1Object,
    Group,
    Options,
    PROTOCOL_TLSv1,
    PROTOCOL_TLSv1_1,
    PROTOCOL_TLSv1_2,
    Purpose,
    TLSVersion,
    VerifyFlags,
    VerifyMode,
    _SSLMethod,
)
from ._exceptions import SSLError
from ._object import MemoryBIO, SSLObject
from ._session import SSLSession, TicketAEAD
from ._socket import SSLSocket
from ._utils import (
    MAXIMUM_VERSION_SUPPORTED,
    MINIMUM_VERSION_SUPPORTED,
    DER_cert_to_PEM_cert,
    PasswordType,
    PeerCertRetDictType,
    PSKClientCbType,
    PSKServerCbType,
    ReadableBuffer,
    SrvnmeCbType,
    StrOrBytesPath,
    certificate_is_ca,
    fsdecode,
    get_cipher,
    get_default_ciphers,
    get_default_verify_paths,
    has_encrypted_pem_header,
    has_valid_first_der_cert,
    has_valid_first_pem_cert,
    load_der_x509_certificates,
    load_ech_config,
    load_pem_x509_certificates,
    parse_certificate,
    parse_cipher_string,
    resolve_password,
    set_err,
)


def _check_password(password: Any) -> None:
    if (
        password is not None
        and not callable(password)
        and not isinstance(password, ReadableBuffer)
        and not isinstance(password, str)
    ):
        raise TypeError("password should be a string or callable")


class SSLContext(_ssl.SSLContext):
    """
    An SSLContext holds various SSL-related configuration options and
    data, such as certificates and possibly a private key.
    """

    _windows_cert_stores = ("CA", "ROOT")

    sslsocket_class: type[SSLSocket] = SSLSocket
    sslobject_class: type[SSLObject] = SSLObject

    def __init__(self, protocol: int | None = None) -> None:
        if protocol is None:
            protocol = PROTOCOL_TLS

        if protocol == PROTOCOL_TLS_CLIENT:
            verify_mode = VerifyMode.CERT_REQUIRED
            check_hostname = True
            fixed_version = None
        elif protocol in (
            PROTOCOL_TLS_SERVER,
            PROTOCOL_TLS,
            PROTOCOL_TLSv1_2,
            PROTOCOL_TLSv1_1,
            PROTOCOL_TLSv1,
        ):
            verify_mode = VerifyMode.CERT_NONE
            check_hostname = False
            if protocol == PROTOCOL_TLSv1_2:
                fixed_version = TLSVersion.TLSv1_2
            elif protocol == PROTOCOL_TLSv1_1:
                fixed_version = TLSVersion.TLSv1_1
            elif protocol == PROTOCOL_TLSv1:
                fixed_version = TLSVersion.TLSv1
            else:
                fixed_version = None
        else:
            raise ValueError(
                f"invalid or unsupported protocol version {protocol}"
            )

        self._protocol: int = protocol
        self._fixed_version: int | None = fixed_version
        self._minimum_version: TLSVersion = TLSVersion.MINIMUM_SUPPORTED
        self._maximum_version: TLSVersion = TLSVersion.MAXIMUM_SUPPORTED
        self._options: Options = Options.OP_ALL
        self._castore_builder: StoreBuilder = StoreBuilder()
        self._ticket_aead: TicketAEAD = TicketAEAD()
        self._verify_mode: VerifyMode = verify_mode
        self._check_hostname: bool = check_hostname
        self._post_handshake_auth: bool = False
        self._credential: tls.Credential | None = None
        self._dh_parameters: tls.DHParameters | None = None
        self._cipher_suites: list[tls.CipherSuite] = get_default_ciphers()
        self._supported_groups: list[tls.NamedGroup] | None = None
        self._npn_protocols: list[bytes] | None = None
        self._alpn_protocols: list[bytes] | None = None
        self._ech_config: bytes | None = None
        self._ech_keys: list[tls.ECHKey] = []
        self._sni_callback: SrvnmeCbType | None = None

    def wrap_socket(  # type: ignore[override]
        self,
        sock: socket,
        server_side: bool = False,
        do_handshake_on_connect: bool = True,
        suppress_ragged_eofs: bool = True,
        server_hostname: str | bytes | None = None,
        session: SSLSession | None = None,
        ech_config: ReadableBuffer | None = None,
    ) -> SSLSocket:
        if ech_config is None:
            ech_config = self._ech_config
        else:
            ech_config = bytes(ech_config)

        return self.sslsocket_class._create(
            sock=sock,
            server_side=server_side,
            do_handshake_on_connect=do_handshake_on_connect,
            suppress_ragged_eofs=suppress_ragged_eofs,
            server_hostname=server_hostname,
            context=self,
            session=session,
            ech_config=ech_config,
        )

    def wrap_bio(  # type: ignore[override]
        self,
        incoming: MemoryBIO,
        outgoing: MemoryBIO,
        server_side: bool = False,
        server_hostname: str | bytes | None = None,
        session: SSLSession | None = None,
        ech_config: ReadableBuffer | None = None,
    ) -> SSLObject:
        if ech_config is None:
            ech_config = self._ech_config
        else:
            ech_config = bytes(ech_config)

        return self.sslobject_class._create(
            incoming,
            outgoing,
            server_side=server_side,
            server_hostname=self._encode_hostname(server_hostname),
            session=session,
            context=self,
            ech_config=ech_config,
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

    def set_outer_alpn_protocols(self, alpn_protocols: Iterable[str]) -> None:
        raise NotImplementedError()

    def set_servername_callback(  # type: ignore[override]
        self, server_name_callback: SrvnmeCbType | None
    ) -> None:
        if server_name_callback is None:
            self.sni_callback = None
        else:
            if not callable(server_name_callback):
                raise TypeError("not a callable object")

            def shim_cb(sslobj, servername, sslctx):  # type: ignore
                servername = self._encode_hostname(servername)
                return server_name_callback(sslobj, servername, sslctx)

            self.sni_callback = shim_cb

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

    def set_ecdh_curve(self, curve: str) -> None:
        if not isinstance(curve, str):
            raise TypeError(f"expected str object, not '{type(curve)}'")
        try:
            group = Group.from_curve_name(curve)
        except ValueError:
            raise ValueError(
                f"unknown elliptic curve name '{curve}'"
            ) from None
        self._supported_groups = [group.group]

    def set_groups(self, grouplist: str, /) -> None:
        if not isinstance(grouplist, str):
            raise TypeError(
                f"set_groups() argument must be str, not {type(grouplist)}"
            )

        groups: list[tls.NamedGroup] = []
        for g in grouplist.split(":"):
            if g.startswith("?"):
                g = g.removeprefix("?")
                unknown = True
            else:
                unknown = False
            try:
                group = Group.from_group_name(g)
            except ValueError:
                if unknown:
                    continue
                raise set_err(SSLError, "unrecognized group") from None
            groups.append(group.group)

        if groups:
            self._supported_groups = groups

    def get_groups(self, *, include_aliases: bool = False) -> list[str]:
        min_version = self._minimum_version
        if min_version == TLSVersion.MINIMUM_SUPPORTED:
            min_version = MINIMUM_VERSION_SUPPORTED
        max_version = self._maximum_version
        if max_version == TLSVersion.MAXIMUM_SUPPORTED:
            max_version = MAXIMUM_VERSION_SUPPORTED

        groups: list[str] = []
        for group in Group.iter():
            if not (
                group.minimum_version <= max_version
                and group.maximum_version >= min_version
            ):
                continue

            groups.append(group.name)
            if include_aliases and group.alias_name is not None:
                groups.append(group.alias_name)

        return groups

    def load_dh_params(self, path: StrOrBytesPath) -> None:
        try:
            dh_parameters = tls.DHParameters.from_pem_file(path)
        except ValueError:
            raise set_err(SSLError, "PEM lib", "PEM", errno=100) from None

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
            if certificate_is_ca(cert):
                x509_ca_count += 1

        return {"x509": x509_count, "crl": 0, "x509_ca": x509_ca_count}

    @overload
    def get_ca_certs(
        self, binary_form: Literal[False] = False
    ) -> list[PeerCertRetDictType]: ...

    @overload
    def get_ca_certs(self, binary_form: Literal[True]) -> list[bytes]: ...

    @overload
    def get_ca_certs(self, binary_form: bool = False) -> Any: ...

    def get_ca_certs(self, binary_form: bool = False) -> Any:
        certs = self._castore_builder.get_certificates()
        if not binary_form:
            return [
                parse_certificate(cert)
                for cert in certs
                if certificate_is_ca(cert)
            ]
        return [
            cert.public_bytes(serialization.Encoding.DER)
            for cert in certs
            if certificate_is_ca(cert)
        ]

    def load_cert_chain(
        self,
        certfile: StrOrBytesPath,
        keyfile: StrOrBytesPath | None = None,
        password: PasswordType | None = None,
    ) -> None:
        certfile = fsdecode(certfile, "certfile")
        if keyfile is not None:
            keyfile = fsdecode(keyfile, "keyfile")

        _check_password(password)

        with open(certfile, "rb") as fp:
            cert_pem = fp.read()

        if keyfile is not None:
            with open(keyfile, "rb") as fp:
                key_pem = fp.read()
        else:
            key_pem = cert_pem

        if has_encrypted_pem_header(key_pem):
            password = resolve_password(password)
        else:
            password = None

        try:
            credential = tls.Credential.from_pem(cert_pem, key_pem, password)
        except ValueError as exc:
            if "not match" in str(exc):
                library = "X509"
                msg = "key values mismatch"
                reason = "KEY_VALUES_MISMATCH"
                errno = 116
            else:
                library = "PEM"
                msg = "PEM lib"
                reason = None
                errno = 100
            raise set_err(SSLError, msg, library, reason, errno) from None

        self._credential = credential

    def load_verify_locations(
        self,
        cafile: StrOrBytesPath | None = None,
        capath: StrOrBytesPath | None = None,
        cadata: str | ReadableBuffer | None = None,
    ) -> None:
        if cafile is None and capath is None and cadata is None:
            raise TypeError("cafile, capath and cadata cannot be all omitted")

        certs_to_add = []

        if cafile is not None:
            with open(cafile, "rb") as fp:
                pem_data = fp.read()
            certs = load_pem_x509_certificates(pem_data)
            certs_to_add.extend(certs)

        if capath is not None:
            capath = fsdecode(capath, "capath")
            self._castore_builder.load_locations(capath=capath)

        if cadata is not None:
            if isinstance(cadata, str):
                if not cadata:
                    raise ValueError("Empty certificate data")
                cadata = cadata.encode("ascii")
                try:
                    certs = load_pem_x509_certificates(cadata)
                except SSLError:
                    if has_valid_first_pem_cert(cadata):
                        raise
                    raise set_err(
                        SSLError,
                        "no start line: cadata does not contain a certificate",
                        errno=0,
                    ) from None

            elif isinstance(cadata, ReadableBuffer):
                if not cadata:
                    raise ValueError("Empty certificate data")
                try:
                    certs = load_der_x509_certificates(cadata)  # type: ignore
                except SSLError:
                    if has_valid_first_der_cert(cadata):  # type: ignore
                        raise
                    raise set_err(
                        SSLError,
                        "not enough data: cadata does not contain a "
                        "certificate",
                        errno=0,
                    ) from None

            else:
                raise TypeError(
                    "cadata should be an ASCII string or a bytes-like object"
                )

            certs_to_add.extend(certs)

        for cert in certs_to_add:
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
        defaults = get_default_verify_paths()

        for name, is_dir in (
            ("cafile", False),
            # ("capath", True),
            ("openssl_cafile", False),
            # ("openssl_capath_env", True),
        ):
            path = getattr(defaults, name, None)
            if path is None:
                continue

            p = Path(path)
            try:
                if is_dir and p.is_dir():
                    self.load_verify_locations(capath=p)
                elif p.is_file():
                    self.load_verify_locations(cafile=p)
            except Exception:
                pass

    def set_ech_config(self, ech_config: ReadableBuffer) -> None:
        if not isinstance(ech_config, ReadableBuffer):
            raise TypeError(
                f"set_ech_config() argument must be bytes-like object, not "
                f"{type(ech_config)}"
            )
        if self._protocol == PROTOCOL_TLS_SERVER:
            raise set_err(
                SSLError,
                "Cannot set ECH configuration on a PROTOCOL_TLS_SERVER "
                "context",
                errno=0,
            ) from None

        self._ech_config = load_ech_config(ech_config)

    def load_ech_keys(
        self,
        keyfile: StrOrBytesPath,
        password: PasswordType | None = None,
        *,
        for_retry: bool = True,
    ) -> None:
        if self._protocol == PROTOCOL_TLS_CLIENT:
            raise set_err(
                SSLError,
                "Cannot load ECH keys into a PROTOCOL_TLS_CLIENT context",
                errno=0,
            ) from None

        keyfile = fsdecode(keyfile, "keyfile")
        _check_password(password)

        with open(keyfile, "rb") as fp:
            pem_data = fp.read()

        if has_encrypted_pem_header(pem_data):
            password = resolve_password(password)
        else:
            password = None

        try:
            key = tls.ECHKey.from_pem(
                pem_data,
                pem_data,
                password,
                is_retry_config=for_retry,
            )
        except (ValueError, TypeError) as exc:
            if "not match" in str(exc):
                library = "X509"
                msg = "key values mismatch"
                reason = "KEY_VALUES_MISMATCH"
                errno = 116
            else:
                library = "PEM"
                msg = "PEM lib"
                reason = None
                errno = 100
            raise set_err(SSLError, msg, library, reason, errno) from None

        self._ech_keys.append(key)

    @property  # type: ignore
    def minimum_version(self) -> TLSVersion:
        return self._minimum_version

    @minimum_version.setter
    def minimum_version(self, value: TLSVersion) -> None:
        self._require_mutable_versions()

        try:
            minimum_version = TLSVersion(value)
        except ValueError:
            raise ValueError(
                f"Unsupported TLS/SSL version {hex(value)}"
            ) from None
        if minimum_version == TLSVersion.MAXIMUM_SUPPORTED:
            minimum_version = MAXIMUM_VERSION_SUPPORTED
        self._minimum_version = minimum_version

    @property  # type: ignore
    def maximum_version(self) -> TLSVersion:
        return self._maximum_version

    @maximum_version.setter
    def maximum_version(self, value: TLSVersion) -> None:
        self._require_mutable_versions()
        try:
            maximum_version = TLSVersion(value)
        except ValueError:
            raise ValueError(
                f"Unsupported TLS/SSL version {hex(value)}"
            ) from None
        if maximum_version == TLSVersion.MINIMUM_SUPPORTED:
            maximum_version = MINIMUM_VERSION_SUPPORTED
        self._maximum_version = maximum_version

    @property  # type: ignore[override]
    def options(self) -> Options:
        return self._options

    @options.setter
    def options(self, value: Options) -> None:
        if value < 0:
            raise OverflowError("can't convert negative int to unsigned")
        if value >= 2**64:
            raise OverflowError("int too big to convert")
        if not isinstance(value, int):
            raise TypeError(f"argument must be int, not '{type(value)}'")
        self._options = Options(value)

    @property
    def check_hostname(self) -> bool:
        return self._check_hostname

    @check_hostname.setter
    def check_hostname(self, value: bool) -> None:
        if value and self._verify_mode == VerifyMode.CERT_NONE:
            self._verify_mode = VerifyMode.CERT_REQUIRED
        self._check_hostname = value

    @property
    def hostname_checks_common_name(self) -> bool:
        return True

    @hostname_checks_common_name.setter
    def hostname_checks_common_name(self, value: bool) -> None:
        raise AttributeError(value)

    @property  # type: ignore[override]
    def sni_callback(self) -> SrvnmeCbType | None:
        return self._sni_callback

    @sni_callback.setter
    def sni_callback(self, value: SrvnmeCbType | None) -> None:
        if self._protocol == PROTOCOL_TLS_CLIENT:
            raise ValueError(
                "sni_callback cannot be set on TLS_CLIENT context"
            )
        if value is not None and not callable(value):
            raise TypeError("not a callable object")
        self._sni_callback = value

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
    def protocol(self) -> _SSLMethod:  # type: ignore[override]
        return _SSLMethod(self._protocol)

    @property  # type: ignore[override]
    def verify_flags(self) -> VerifyFlags:
        return VerifyFlags.VERIFY_DEFAULT

    @verify_flags.setter
    def verify_flags(self, value: VerifyFlags) -> None:
        raise NotImplementedError

    @property  # type: ignore[override]
    def verify_mode(self) -> VerifyMode:
        return self._verify_mode

    @verify_mode.setter
    def verify_mode(self, value: VerifyMode) -> None:
        if not isinstance(value, int):
            raise TypeError(
                f"'{type(value)}' object cannot be interpreted as an integer"
            )
        try:
            verify_mode = VerifyMode(value)
        except ValueError:
            raise ValueError("invalid value for verify_mode") from None
        if verify_mode == VerifyMode.CERT_NONE and self.check_hostname:
            raise ValueError(
                "Cannot set verify_mode to CERT_NONE when check_hostname is "
                "enabled."
            )
        self._verify_mode = verify_mode

    @property
    def num_tickets(self) -> int:
        return 2

    @num_tickets.setter
    def num_tickets(self, value: int) -> int:
        if self._protocol == PROTOCOL_TLS_CLIENT:
            raise ValueError("SSLContext is not a server context.")
        raise NotImplementedError

    def _wrap_socket(
        self,
        sock: socket,
        server_side: bool,
        server_hostname: str | None = None,
        owner: Any | None = None,
        session: SSLSession | None = None,
    ) -> Any:
        return SSLConnection(
            sock=sock,
            context=self,
            server_side=server_side,
            server_hostname=server_hostname,
            owner=owner,
            session=session,
        )

    def _wrap_bio(
        self,
        incoming: MemoryBIO,
        outgoing: MemoryBIO,
        server_side: bool,
        server_hostname: str | None = None,
        owner: Any | None = None,
        session: SSLSession | None = None,
    ) -> Any:
        return SSLConnection(
            incoming=incoming,
            outgoing=outgoing,
            context=self,
            server_side=server_side,
            server_hostname=server_hostname,
            owner=owner,
            session=session,
        )

    def _encode_hostname(self, hostname: str | bytes | None) -> str | None:
        if hostname is None:
            return None
        elif isinstance(hostname, str):
            return hostname.encode("idna").decode("ascii")
        else:
            return hostname.decode("ascii")

    def _require_mutable_versions(self) -> None:
        if self._fixed_version is not None:
            raise ValueError(
                "The context's protocol doesn't support modification of "
                "highest and lowest version."
            )

    def _get_version(self, value: TLSVersion) -> tls.TLSVersion:
        if self._protocol == PROTOCOL_TLSv1:
            return tls.TLSVersion.TLSv1
        if self.protocol == PROTOCOL_TLSv1_1:
            return tls.TLSVersion.TLSv1_1
        if self.protocol == PROTOCOL_TLSv1_2:
            return tls.TLSVersion.TLSv1_2
        if value == TLSVersion.MAXIMUM_SUPPORTED:
            value = MAXIMUM_VERSION_SUPPORTED
        elif value == TLSVersion.MINIMUM_SUPPORTED:
            value = MINIMUM_VERSION_SUPPORTED
        return tls.TLSVersion(value)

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
            "grease_ech": bool(self.options & Options.OP_ECH_GREASE),
        }

        maximum_version = self._get_version(self._maximum_version)
        if maximum_version is not None:
            config["maximum_version"] = maximum_version

        minimum_version = self._get_version(self._minimum_version)
        if minimum_version is not None:
            if (
                maximum_version is not None
                and minimum_version > maximum_version
            ):
                minimum_version = maximum_version
            config["minimum_version"] = minimum_version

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

        if self._ech_keys:
            config["ech_keys"] = self._ech_keys

        return config


def create_default_context(
    purpose: Purpose = Purpose.SERVER_AUTH,
    *,
    cafile: StrOrBytesPath | None = None,
    capath: StrOrBytesPath | None = None,
    cadata: str | ReadableBuffer | None = None,
) -> SSLContext:
    if not isinstance(purpose, ASN1Object):  # type: ignore[misc]
        raise TypeError(purpose)

    from ._context import SSLContext

    if purpose == Purpose.SERVER_AUTH:
        context = SSLContext(PROTOCOL_TLS_CLIENT)
        context.verify_mode = VerifyMode.CERT_REQUIRED
        context.check_hostname = True
    elif purpose == Purpose.CLIENT_AUTH:
        context = SSLContext(PROTOCOL_TLS_SERVER)
    else:
        raise ValueError(purpose)

    if cafile or capath or cadata:
        context.load_verify_locations(cafile, capath, cadata)  # type: ignore
    elif context.verify_mode != VerifyMode.CERT_NONE:
        # no explicit cafile, capath or cadata but the verify mode is
        # CERT_OPTIONAL or CERT_REQUIRED. Let's try to load default system
        # root CA certificates for the given purpose. This may fail silently.
        context.load_default_certs(purpose)

    return context


def get_server_certificate(
    addr: tuple[str, int],
    ssl_version: int = PROTOCOL_TLS_CLIENT,
    ca_certs: StrOrBytesPath | None = None,
    timeout: float | int = _GLOBAL_DEFAULT_TIMEOUT,
) -> str:
    """Retrieve the certificate from the server at the specified address,
    and return it as a PEM-encoded string.
    If 'ca_certs' is specified, validate the server cert against it and
    check that it matches the hostname.
    If 'ssl_version' is specified, use it in the connection attempt.
    If 'timeout' is specified, use it in the connection attempt.
    """

    host, _ = addr
    if ca_certs is not None:
        cert_reqs = CERT_REQUIRED
    else:
        cert_reqs = CERT_NONE
    context = _create_stdlib_context(
        ssl_version,
        cert_reqs=cert_reqs,
        check_hostname=ca_certs is not None,
        cafile=ca_certs,
    )
    with create_connection(addr, timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as sslsock:
            dercert = sslsock.getpeercert(True)
    assert dercert is not None
    return DER_cert_to_PEM_cert(dercert)


# internals


def _create_unverified_context(
    protocol: int | None = None,
    *,
    cert_reqs: VerifyMode = CERT_NONE,
    check_hostname: bool = False,
    purpose: Purpose = Purpose.SERVER_AUTH,
    certfile: StrOrBytesPath | None = None,
    keyfile: StrOrBytesPath | None = None,
    cafile: StrOrBytesPath | None = None,
    capath: StrOrBytesPath | None = None,
    cadata: str | ReadableBuffer | None = None,
) -> SSLContext:
    """Create a SSLContext object for Python stdlib modules

    All Python stdlib modules shall use this function to create SSLContext
    objects in order to keep common settings in one place. The configuration
    is less restrict than create_default_context()'s to increase backward
    compatibility.
    """
    if not isinstance(purpose, _ssl._ASN1Object):
        raise TypeError(purpose)

    # SSLContext sets OP_NO_SSLv2, OP_NO_SSLv3, OP_NO_COMPRESSION,
    # OP_CIPHER_SERVER_PREFERENCE, OP_SINGLE_DH_USE and OP_SINGLE_ECDH_USE
    # by default.
    if purpose == Purpose.SERVER_AUTH:
        # verify certs and host name in client mode
        if protocol is None:
            protocol = PROTOCOL_TLS_CLIENT
    elif purpose == Purpose.CLIENT_AUTH:
        if protocol is None:
            protocol = PROTOCOL_TLS_SERVER
    else:
        raise ValueError(purpose)

    context = SSLContext(protocol)
    # Setting verify_mode to CERT_NONE fails while check_hostname is
    # enabled, so assign check_hostname first (gh-114905).
    context.check_hostname = check_hostname
    if cert_reqs is not None:
        context.verify_mode = cert_reqs

    if keyfile and not certfile:
        raise ValueError("certfile must be specified")
    if certfile:
        context.load_cert_chain(certfile, keyfile)

    # load CA root certs
    if cafile or capath or cadata:
        context.load_verify_locations(cafile, capath, cadata)
    elif context.verify_mode != CERT_NONE:
        # no explicit cafile, capath or cadata but the verify mode is
        # CERT_OPTIONAL or CERT_REQUIRED. Let's try to load default system
        # root CA certificates for the given purpose. This may fail silently.
        context.load_default_certs(purpose)
    # OpenSSL 1.1.1 keylog file
    keylogfile = os.environ.get("SSLKEYLOGFILE")
    if keylogfile and not sys.flags.ignore_environment:
        context.keylog_filename = keylogfile
    return context


_create_stdlib_context = _create_unverified_context
