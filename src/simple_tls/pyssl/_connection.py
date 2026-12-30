from __future__ import annotations

import ssl as _ssl
import sys
import weakref
from collections.abc import Callable
from socket import socket
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, NoReturn, cast

from cryptography.hazmat.primitives import serialization

from simple_tls import tls
from simple_tls.crypto.utils import bytes_to_str, str_to_bytes

from ._constants import (
    PROTOCOL_TLS_CLIENT,
    PROTOCOL_TLS_SERVER,
    ECHStatus,
    Group,
    Options,
    SSLErrorNumber,
)
from ._exceptions import (
    SSLEOFError,
    SSLError,
    SSLWantReadError,
    SSLWantWriteError,
    SSLZeroReturnError,
)
from ._session import SSLSession
from ._utils import (
    _OPENSSL_VERSION_NAMES,
    PeerCertRetType,
    ReadableBuffer,
    WritableBuffer,
    get_cipher_tuple,
    load_ech_config,
    map_alerts,
    parse_certificate,
    set_err,
)

if TYPE_CHECKING:
    from ._context import SSLContext

MemoryBIO = _ssl.MemoryBIO


class SSLConnection:
    def __init__(
        self,
        *,
        context: SSLContext,
        incoming: MemoryBIO | None = None,
        outgoing: MemoryBIO | None = None,
        sock: socket | None = None,
        owner: Any | None = None,
        server_side: bool = False,
        server_hostname: str | None = None,
        session: SSLSession | None = None,
        ech_config: bytes | None = None,
    ) -> None:
        if server_hostname is not None:
            if not isinstance(server_hostname, str):
                raise TypeError(
                    f"argument must be str, not "
                    f"{type(server_hostname).__name__}"
                )

        if server_side:
            if context.protocol == PROTOCOL_TLS_CLIENT:
                raise set_err(
                    SSLError,
                    "Cannot create a server socket with a PROTOCOL_TLS_CLIENT "
                    "context",
                    errno=0,
                )
        else:
            if context.protocol == PROTOCOL_TLS_SERVER:
                raise set_err(
                    SSLError,
                    "Cannot create a client socket with a PROTOCOL_TLS_SERVER "
                    "context",
                    errno=0,
                )

        if incoming is not None and outgoing is not None:
            self._perform_io = self._perform_io_bio
            self._incoming: MemoryBIO = incoming
            self._outgoing: MemoryBIO = outgoing
        elif sock is not None:
            self._perform_io = self._perform_io_sock
            self._sock: socket = sock
            self._pending_write: bytearray = bytearray()
        else:
            raise ValueError("either bio or socket should be provided")

        self._conn: tls.TLSConnection | None = None
        self._server_side: bool = server_side
        self._context: SSLContext = context
        self._owner: weakref.ReferenceType[Any] | None = None
        self._server_hostname: str | None = server_hostname
        self._session: SSLSession | None = None
        self._alpn_protocols: list[bytes] | None = None
        self._ech_config: bytes | None = ech_config
        self._got_eof_error: bool = False

        self.context = context
        if owner is not None:
            self.owner = owner
        if session is not None:
            self.session = session

    @property
    def server_side(self) -> bool:
        return self._server_side

    @property
    def context(self) -> SSLContext:
        return self._context

    @context.setter
    def context(self, value: SSLContext) -> None:
        from ._context import SSLContext

        if not isinstance(value, SSLContext):
            raise TypeError("The value must be a SSLContext")
        self._context = value

    @property
    def owner(self) -> Any:
        if self._owner is None:
            return None
        return self._owner()

    @owner.setter
    def owner(self, value: Any) -> None:
        self._owner = weakref.ref(value)

    @property
    def server_hostname(self) -> str | None:
        return self._server_hostname

    @server_hostname.setter
    def server_hostname(self, value: Any) -> None:
        raise AttributeError(
            f"attribute 'server_hostname' of '{type(self).__module__}' "
            f"objects is not writable"
        )

    @property
    def session(self) -> SSLSession | None:
        if self._conn is not None and self._conn.session is not None:
            return SSLSession(self._context, self._conn.session)
        return self._session

    @session.setter
    def session(self, value: SSLSession | None) -> None:
        if value is not None:
            if not isinstance(value, SSLSession):
                raise TypeError("Value is not a SSLSession.")
            if self.context is not value.context:
                raise ValueError("Session refers to a different SSLContext.")
        if self.server_side:
            raise ValueError("Cannot set session for server-side SSLSocket.")
        if self._conn is not None:
            raise ValueError("Cannot set session after handshake.")
        self._session = value

    @property
    def session_reused(self) -> bool:
        if self._conn is None:
            return False
        return self._conn.session_reused

    def set_ech_config(self, ech_config: ReadableBuffer) -> None:
        if not isinstance(ech_config, ReadableBuffer):
            raise TypeError(
                f"set_ech_config() argument must be bytes-like object, not "
                f"{type(ech_config)}"
            )
        if self.server_side:
            raise ValueError(
                "Cannot set ECH configuration for server-side SSLSocket."
            )
        if self._conn is not None:
            raise ValueError("Cannot set ECH configuration after handshake.")

        self._ech_config = load_ech_config(ech_config)

    def do_handshake(self) -> None:
        if self._conn is None:
            self._init_conn()

        conn = cast(tls.TLSConnection, self._conn)
        self._perform_io(conn.do_handshake)

    def shutdown(self) -> None:
        if self._conn is not None:
            self._perform_io(self._conn.shutdown)

    def read(
        self, len: int = 1024, buffer: WritableBuffer | None = None
    ) -> bytes:
        if buffer is None and len < 0:
            raise ValueError("negative length not allowed")

        if self._conn is None:
            self._init_conn()

        conn = cast(tls.TLSConnection, self._conn)
        try:
            if buffer is None:
                if len == 0:
                    return b""
                return self._perform_io(conn.read, len, buffer)
            with memoryview(buffer).cast("B") as view:
                if len < 0:
                    len = view.nbytes
                else:
                    len = min(len, view.nbytes)
                if len == 0:
                    return 0  # type: ignore
                return self._perform_io(conn.read, len, view)
        except SSLZeroReturnError:
            if buffer is not None:
                return 0  # type: ignore
            return b""

    def write(self, data: ReadableBuffer) -> int:
        """
        Write 'data' to the SSL object and return the number of bytes
        written.

        The 'data' argument must support the buffer interface.
        """
        if not data:
            return 0

        if self._conn is None:
            self._init_conn()

        conn = cast(tls.TLSConnection, self._conn)
        try:
            return self._perform_io(conn.write, data)
        except SSLZeroReturnError:
            self._raise_eof()

    def pending(self) -> int:
        if self._conn is None:
            return 0
        return self._conn.pending()

    def version(self) -> str | None:
        if self._conn is not None:
            version = self._conn.protocol_version
            if version is not None:
                return _OPENSSL_VERSION_NAMES[version][1]
        return None

    def cipher(self) -> tuple[str, str, int] | None:
        if self._conn is not None:
            cipher_suite = self._conn.cipher_suite
            if cipher_suite is not None:
                return get_cipher_tuple(cipher_suite)
        return None

    def group(self) -> str | None:
        if self._conn is not None:
            group = self._conn.group
            if group is not None:
                return Group.from_group_id(group).group_name
        return None

    def shared_ciphers(self) -> list[tuple[str, str, int]] | None:
        if not self.server_side or self._conn is None:
            return None

        peer_cipher_suites = self._conn.get_peer_cipher_suites()
        if peer_cipher_suites is None:
            return None

        return [
            get_cipher_tuple(tls.CipherSuite(c))
            for c in peer_cipher_suites
            if c in self._conn.configuration.cipher_suites
        ]

    def selected_npn_protocol(self) -> str | None:
        if self._conn is not None:
            protocol = self._conn.npn_negotiated
            if protocol is not None:
                return protocol.decode()
        return None

    def selected_alpn_protocol(self) -> str | None:
        if self._conn is not None:
            protocol = self._conn.alpn_negotiated
            if protocol is not None:
                return protocol.decode()
        return None

    def get_ech_retry_config(self) -> bytes:
        if self._conn is not None:
            return self._conn.get_peer_ech_retry_configs() or b""
        return b""

    def get_ech_status(self) -> tuple[ECHStatus, str | None, str | None]:
        inner_sni = None
        outer_sni = None

        if self._conn is not None:
            configuration = self._conn.configuration
            ech_status = self._conn.ech_status

            if self.server_side:
                if configuration.ech_keys is None:
                    status = ECHStatus.ECH_STATUS_NOT_CONFIGURED
                elif ech_status == tls.ECHStatus.ACCEPTED:
                    status = ECHStatus.ECH_STATUS_SUCCESS
                    inner_sni = self._conn.server_name
                    outer_sni = self._conn.public_server_name
                elif ech_status == tls.ECHStatus.REJECTED:
                    status = ECHStatus.ECH_STATUS_FAILED_ECH
                else:
                    status = ECHStatus.ECH_STATUS_NOT_TRIED
            else:
                if configuration.ech_config_list is None:
                    if configuration.grease_ech:
                        status = ECHStatus.ECH_STATUS_GREASE
                    else:
                        status = ECHStatus.ECH_STATUS_NOT_CONFIGURED
                elif ech_status == tls.ECHStatus.ACCEPTED:
                    status = ECHStatus.ECH_STATUS_SUCCESS
                    inner_sni = self._conn.server_name
                    outer_sni = self._conn.public_server_name
                elif ech_status == tls.ECHStatus.REJECTED:
                    if not self.get_ech_retry_config():
                        status = ECHStatus.ECH_STATUS_FAILED
                        inner_sni = self._conn.server_name
                        outer_sni = self._conn.server_name
                    else:
                        status = ECHStatus.ECH_STATUS_FAILED_ECH
                else:
                    status = ECHStatus.ECH_STATUS_NOT_TRIED
        else:
            if self._ech_config is None:
                status = ECHStatus.ECH_STATUS_NOT_CONFIGURED
            else:
                status = ECHStatus.ECH_STATUS_NOT_TRIED

        return status, bytes_to_str(inner_sni), bytes_to_str(outer_sni)

    def getpeercert(self, binary_form: bool = False) -> PeerCertRetType:
        """
        Returns a formatted version of the data in the certificate provided
        by the other end of the SSL channel.

        Return None if no certificate was provided, {} if a certificate was
        provided, but not validated.
        """
        if self._conn is None or not self._conn.handshake_complete:
            raise ValueError("handshake not done yet")

        cert = self._conn.get_peer_certificate()
        if cert is None:
            return None
        if binary_form:
            return cert.public_bytes(serialization.Encoding.DER)
        chain = self._conn.get_verified_cert_chain()
        if chain:
            assert chain[0] == cert
            return parse_certificate(cert)
        return {}

    def get_verified_chain(self) -> list[bytes] | None:  # type: ignore[override]
        if self._conn is not None:
            chain = self._conn.get_verified_cert_chain()
            return [c.public_bytes(serialization.Encoding.DER) for c in chain]
        return None

    def get_unverified_chain(self) -> list[bytes] | None:
        if self._conn is not None:
            chain = self._conn.get_peer_cert_chain()
            return [c.public_bytes(serialization.Encoding.DER) for c in chain]
        return None

    def get_channel_binding(self, cb_type: str) -> bytes | None:
        raise ValueError(f"'{cb_type}' channel binding type not implemented")

    # internals

    def _init_conn(self) -> None:
        if self._conn is not None:
            return

        context = self._context
        config_kwargs = context._config_data()

        if not self.server_side:
            session = None
            if not (self._context.options & Options.OP_NO_TICKET):
                if self._session is not None:
                    session = self._session.raw

            configuration = tls.TLSConfiguration(
                is_server=False,
                server_name=str_to_bytes(
                    self._server_hostname, encoding="ascii"
                ),
                ech_config_list=self._ech_config,
                session=session,
                **config_kwargs,
            )
            client_hello_callback = None
        else:
            self._alpn_protocols = config_kwargs.pop("alpn_protocols")
            configuration = tls.TLSConfiguration(
                is_server=True,
                **config_kwargs,
            )
            client_hello_callback = self._do_sni_callback

        self._conn = tls.TLSConnection(
            configuration=configuration,
            client_hello_callback=client_hello_callback,
        )

    def _do_sni_callback(
        self, info: tls.ClientHelloInfo, context: tls.HandshakeContext
    ) -> None:
        callback = self._context.sni_callback
        if callback is not None:
            owner = None
            if self._owner is not None:
                owner = self._owner()
            if owner is None:
                raise set_err(
                    SSLError,
                    "callback failed",
                    library="SSL",
                    reason="CALLBACK_FAILED",
                    errno=1,
                )

            sni = (
                info.server_name.decode("ascii")
                if info.server_name is not None
                else None
            )
            try:
                desc = callback(owner, sni, self._context)
            except BaseException as exc:
                desc = tls.AlertDescription.HANDSHAKE_FAILURE
                sys.unraisablehook(
                    SimpleNamespace(
                        exc_type=type(exc),
                        exc_value=exc,
                        exc_traceback=exc.__traceback__,
                        err_msg=None,
                        object=callback,
                    )
                )

            if desc is not None and not isinstance(desc, int):
                desc = tls.AlertDescription.INTERNAL_ERROR
                sys.unraisablehook(
                    SimpleNamespace(
                        exc_type=TypeError,
                        exc_value=TypeError(desc),
                        exc_traceback=None,
                        err_msg=None,
                        object=callback,
                    )
                )

            config = self._context._config_data()
            context.alert_description = desc
            context.credential = config.get("credential", None)
            context.verify_mode = config.get(
                "verify_mode", context.verify_mode
            )

        # ssl did not send no application protocol alert
        if self._alpn_protocols and info.alpn_protocols:
            for protocol in self._alpn_protocols:
                if protocol in info.alpn_protocols:
                    context.alpn_protocol = protocol
                    break

    def _perform_io_bio(self, func: Callable, *args: Any) -> Any:
        if self._got_eof_error:
            self._raise_eof()

        conn = cast(tls.TLSConnection, self._conn)

        incoming_data = self._incoming.read()
        if incoming_data:
            conn.bio_write(incoming_data)

        try:
            return func(*args)
        except tls.TLSWantReadError:
            if self._incoming.eof and not incoming_data:
                self._raise_eof()
            raise set_err(
                SSLWantReadError,
                "The operation did not complete (read)",
                errno=SSLErrorNumber.SSL_ERROR_WANT_READ,
            ) from None
        except tls.TLSEOFError:
            self._raise_eof()
        except tls.TLSZeroReturnError:
            raise set_err(
                SSLZeroReturnError,
                "connection closed",
                errno=SSLErrorNumber.SSL_ERROR_ZERO_RETURN,
            ) from None
        except tls.TLSAlert as exc:
            raise map_alerts(self, exc) from exc
        finally:
            while True:
                outgoing_data = conn.bio_read(65535)
                if not outgoing_data:
                    break
                self._outgoing.write(outgoing_data)

    def _perform_io_sock(self, func: Callable, *args: Any) -> Any:
        """
        Drive a TLS operation safely in non-blocking mode.
        """
        if self._got_eof_error:
            self._raise_eof()
        if self._pending_write:
            self._write_sock()

        assert not self._pending_write

        while True:
            try:
                result = func(*args)
                break
            except tls.TLSWantReadError:
                self._write_sock()
                self._read_sock()
            except tls.TLSEOFError:
                self._raise_eof()
            except tls.TLSZeroReturnError:
                raise set_err(
                    SSLZeroReturnError,
                    "connection closed",
                    errno=SSLErrorNumber.SSL_ERROR_ZERO_RETURN,
                ) from None
            except tls.TLSAlert as exc:
                try:
                    self._write_sock()
                except SSLError:
                    pass
                raise map_alerts(self, exc) from exc

        self._write_sock()

        return result

    def _write_sock(self) -> None:
        """
        Flush pending TLS ciphertext to the underlying socket.
        Correctly handles partial writes.
        """
        conn = cast(tls.TLSConnection, self._conn)

        # Flush previously unsent ciphertext
        while self._pending_write:
            try:
                sent = socket.send(self._sock, self._pending_write)
            except BlockingIOError:
                raise set_err(
                    SSLWantWriteError,
                    "The operation did not complete (write)",
                    errno=SSLErrorNumber.SSL_ERROR_WANT_WRITE,
                ) from None

            if sent == 0:
                self._raise_eof()
            del self._pending_write[:sent]

        # Drain new ciphertext from TLS BIO
        while True:
            data = conn.bio_read(65535)
            if not data:
                break

            total_sent = 0
            while total_sent < len(data):
                try:
                    sent = socket.send(self._sock, data[total_sent:])
                except BlockingIOError:
                    self._pending_write.extend(data[total_sent:])
                    raise set_err(
                        SSLWantWriteError,
                        "The operation did not complete (write)",
                        errno=SSLErrorNumber.SSL_ERROR_WANT_WRITE,
                    ) from None

                if sent == 0:
                    self._raise_eof()
                total_sent += sent

    def _read_sock(self) -> None:
        """
        Read raw TLS ciphertext from socket and feed it into SSL BIO.
        """
        try:
            data = socket.recv(self._sock, 65535)
        except BlockingIOError:
            raise set_err(
                SSLWantReadError,
                "The operation did not complete (read)",
                errno=SSLErrorNumber.SSL_ERROR_WANT_READ,
            ) from None

        if not data:
            self._raise_eof()

        cast(tls.TLSConnection, self._conn).bio_write(data)

    def _raise_eof(self) -> NoReturn:
        self._got_eof_error = True
        raise set_err(
            SSLEOFError,
            "EOF occurred in violation of protocol",
            library="SSL",
            reason="UNEXPECTED_EOF_WHILE_READING",
            errno=SSLErrorNumber.SSL_ERROR_EOF,
        ) from None
