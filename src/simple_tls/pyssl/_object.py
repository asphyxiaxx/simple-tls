from __future__ import annotations

import ssl as _ssl
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Literal, overload

from cryptography.hazmat.primitives import serialization

from simple_tls import tls
from simple_tls.crypto.utils import bytes_to_str, str_to_bytes

from ._constants import ECHStatus, Options
from ._exceptions import (
    SSLEOFError,
    SSLError,
    SSLWantReadError,
    SSLZeroReturnError,
)
from ._session import SSLSession
from ._utils import (
    ECHConfigListType,
    PeerCertRetDictType,
    ReadableBuffer,
    SrvnmeCbType,
    SSLConnection,
    WritableBuffer,
    get_cipher_tuple,
    get_version_name,
    load_ech_config_list,
    map_ech_status,
    parse_certificate,
    serialize_ech_configs,
)

if TYPE_CHECKING:
    from ._context import SSLContext


class SSLObject(_ssl.SSLObject):
    _context: SSLContext
    _incoming: _ssl.MemoryBIO
    _outgoing: _ssl.MemoryBIO
    _sslobj: SSLConnection
    _session: SSLSession | None
    _sni_callback: SrvnmeCbType | None
    _server_side: bool
    _server_hostname: str | None
    _peer_ech_configs: list[tls.ECHConfig] | None

    @classmethod
    def _create(
        cls,
        incoming: _ssl.MemoryBIO,
        outgoing: _ssl.MemoryBIO,
        server_side: bool = False,
        server_hostname: str | bytes | None = None,
        session: SSLSession | None = None,
        context: SSLContext | None = None,
        peer_ech_configs: ECHConfigListType | None = None,
    ) -> SSLObject:
        if context is None:
            raise ValueError("context not provided")

        self = cls.__new__(cls)
        self._server_side = server_side
        self._server_hostname = bytes_to_str(server_hostname)
        self._peer_ech_configs = load_ech_config_list(peer_ech_configs)
        self._sni_callback = context._sni_callback

        if context.protocol == _ssl.PROTOCOL_TLS_SERVER and not server_side:
            raise TypeError(
                "Cannot create a client socket with a PROTOCOL_TLS_SERVER "
                "context"
            )
        if context.protocol == _ssl.PROTOCOL_TLS_CLIENT and server_side:
            raise TypeError(
                "Cannot create a server socket with a PROTOCOL_TLS_CLIENT "
                "context"
            )

        config_kwargs = context._config_data()
        if not server_side:
            config = tls.TLSConfiguration(
                is_server=server_side,
                server_name=str_to_bytes(self.server_hostname),
                peer_ech_configs=self._peer_ech_configs,
                session=session.session if session is not None else None,
                **config_kwargs,
            )
            new_session_callback = self._new_session_handler
            client_hello_callback = None
        else:
            config = tls.TLSConfiguration(
                is_server=server_side, **config_kwargs
            )
            new_session_callback = None
            client_hello_callback = self._do_sni_callback

        self._sslobj = SSLConnection(
            configuration=config,
            new_session_callback=new_session_callback,
            client_hello_callback=client_hello_callback,
        )
        self._incoming = incoming
        self._outgoing = outgoing
        self._context = context
        return self

    @property  # type: ignore[override]
    def context(self) -> SSLContext:
        """
        The SSLContext that is currently in use.
        """
        return self._context

    @context.setter
    def context(self, context: SSLContext) -> None:
        self._context = context

    @property
    def server_side(self) -> bool:
        """Whether this is a server-side socket."""
        return self._server_side

    @property
    def server_hostname(self) -> str | None:
        """
        The currently set server hostname (for SNI), or ``None`` if no
        server hostname is set.
        """
        return self._server_hostname

    @property
    def session(self) -> SSLSession | None:  # type: ignore[override]
        return self._session

    @property
    def session_reused(self) -> bool:
        """Was the client session reused during handshake"""
        return self._sslobj.session_reused

    @property
    def ech_status(self) -> ECHStatus:
        if self._sslobj is not None:
            return map_ech_status(self._sslobj.ech_status)
        return ECHStatus.NONE

    def read(
        self, len: int = 1024, buffer: WritableBuffer | None = None
    ) -> bytes:
        """
        Read up to 'len' bytes from the SSL object and return them.

        If 'buffer' is provided, read into this buffer and return the
        number of bytes read.
        """
        try:
            return self._perform_io(self._sslobj.read, len, buffer)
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
        return self._perform_io(self._sslobj.write, data)

    def get_peer_ech_retry_configs(self) -> bytes | None:
        retry_configs = self._sslobj.get_peer_ech_retry_configs()
        if retry_configs is not None:
            return serialize_ech_configs(retry_configs)
        return None

    @overload
    def getpeercert(
        self, binary_form: Literal[False] = False
    ) -> PeerCertRetDictType | None: ...

    @overload
    def getpeercert(self, binary_form: Literal[True]) -> bytes | None: ...

    @overload
    def getpeercert(
        self, binary_form: bool
    ) -> PeerCertRetDictType | bytes | None: ...

    def getpeercert(
        self, binary_form: bool = False
    ) -> PeerCertRetDictType | bytes | None:
        """
        Returns a formatted version of the data in the certificate provided
        by the other end of the SSL channel.

        Return None if no certificate was provided, {} if a certificate was
        provided, but not validated.
        """
        chain = self._sslobj.get_verified_chain()
        if chain:
            peercert = chain[0]
            if binary_form:
                return peercert.public_bytes(serialization.Encoding.DER)
            return parse_certificate(peercert)
        return None

    def get_verified_chain(self) -> list[bytes]:
        """
        Returns verified certificate chain provided by the other end of the
        SSL channel as a list of DER-encoded bytes.
        """
        chain = self._sslobj.get_verified_chain()
        return [c.public_bytes(serialization.Encoding.DER) for c in chain]

    def get_unverified_chain(self) -> list[bytes]:
        """
        Returns raw certificate chain provided by the other end of the SSL
        channel as a list of DER-encoded bytes.
        """
        chain = self._sslobj.get_peer_cert_chain()
        return [c.public_bytes(serialization.Encoding.DER) for c in chain]

    def selected_npn_protocol(self) -> str | None:
        """
        Return the currently selected NPN protocol as a string, or ``None``
        if a next protocol was not negotiated or if NPN is not supported by one
        of the peers.
        """
        return bytes_to_str(self._sslobj.npn_negotiated)

    def selected_alpn_protocol(self) -> str | None:
        """
        Return the currently selected ALPN protocol as a string, or ``None``
        if a next protocol was not negotiated or if ALPN is not supported by
        one of the peers.
        """
        return bytes_to_str(self._sslobj.alpn_negotiated)

    def cipher(self) -> tuple[str, str, int] | None:
        """
        Return the currently selected cipher as a 3-tuple
        ``(name, ssl_version, secret_bits)``.
        """
        cipher_suite = self._sslobj.cipher_suite
        if cipher_suite is not None:
            cipher = get_cipher_tuple(cipher_suite)
            assert cipher is not None
            return cipher
        return None

    def shared_ciphers(self) -> list[tuple[str, str, int]] | None:
        """
        Return a list of ciphers shared by the client during the handshake or
        None if this is not a valid server connection.
        """
        cipher_suites = self._sslobj.get_peer_ciphers()
        if cipher_suites is not None:
            ciphers = []
            for cipher_suite in cipher_suites:
                cipher = get_cipher_tuple(cipher_suite)
                if cipher is None:
                    continue
                ciphers.append(cipher)
            return ciphers
        return None

    def compression(self) -> None:
        """
        Return the current compression algorithm in use, or ``None`` if
        compression was not negotiated or not supported by one of the peers.
        """
        return None

    def pending(self) -> int:
        """
        Return the number of bytes that can be read immediately.
        """
        return self._sslobj.pending()

    def do_handshake(self) -> None:
        """
        Start the SSL/TLS handshake.
        """
        self._perform_io(self._sslobj.do_handshake)

    def unwrap(self) -> None:
        """
        Start the SSL shutdown handshake.
        """
        self._sslobj.shutdown()

    def get_channel_binding(self, cb_type: str = "tls-unique") -> bytes | None:
        """
        Get channel binding data for current connection.  Raise ValueError
        if the requested `cb_type` is not supported.  Return bytes of the data
        or None if the data is not available (e.g. before the handshake).
        """
        raise NotImplementedError()

    def version(self) -> str | None:
        """
        Return a string identifying the protocol version used by the
        current SSL channel.
        """
        version = self._sslobj.protocol_version
        if version is not None:
            return get_version_name(version)
        return None

    def verify_client_post_handshake(self) -> None:
        raise NotImplementedError("Post handshake auth is not supported")

    def _new_session_handler(self, session: tls.TLSSession) -> None:
        if not (self.context.options & Options.OP_NO_TICKET):
            self._session = SSLSession(session)

    def _do_sni_callback(
        self, info: tls.ClientHelloInfo, context: tls.HandshakeContext
    ) -> None:
        if self._sni_callback is None:
            return

        sni = bytes_to_str(info.server_name)
        alert_description = self._sni_callback(self, sni, self.context)
        config = self.context._config_data()
        context.alert_description = alert_description
        context.credential = config.get("credential", None)
        context.verify_mode = config.get("verify_mode", context.verify_mode)

    def _perform_io(self, func: Callable, *args: Any) -> Any:
        incoming_data = self._incoming.read()
        if incoming_data:
            self._sslobj.bio_write(incoming_data)

        try:
            return func(*args)
        except tls.TLSWantReadError:
            if self._incoming.eof and not incoming_data:
                raise SSLEOFError from None
            raise SSLWantReadError from None
        except tls.TLSEOFError:
            raise SSLEOFError from None
        except tls.TLSZeroReturnError:
            raise SSLZeroReturnError from None
        except tls.TLSError as exc:
            raise SSLError(exc) from exc
        finally:
            while True:
                outgoing_data = self._sslobj.bio_read(65535)
                if not outgoing_data:
                    break
                self._outgoing.write(outgoing_data)
