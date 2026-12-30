from __future__ import annotations

import ssl as _ssl
from typing import TYPE_CHECKING, Literal, overload

from ._connection import SSLConnection
from ._constants import ECHStatus
from ._session import SSLSession
from ._utils import (
    PeerCertRetDictType,
    PeerCertRetType,
    ReadableBuffer,
    WritableBuffer,
    check_sslobject_params,
)

if TYPE_CHECKING:
    from ._context import SSLContext

MemoryBIO = _ssl.MemoryBIO


class SSLObject(_ssl.SSLObject):
    _sslobj: SSLConnection

    @classmethod
    def _create(
        cls,
        incoming: _ssl.MemoryBIO,
        outgoing: _ssl.MemoryBIO,
        server_side: bool = False,
        server_hostname: str | None = None,
        session: SSLSession | None = None,
        context: SSLContext | None = None,
        ech_config: bytes | None = None,
    ) -> SSLObject:
        if context is None:
            raise ValueError("context not provided")

        check_sslobject_params(
            server_side=server_side,
            context=context,
            server_hostname=server_hostname,
            session=session,
            ech_config=ech_config,
        )

        self = cls.__new__(cls)
        sslobj = context._wrap_bio(
            incoming=incoming,
            outgoing=outgoing,
            server_side=server_side,
            server_hostname=server_hostname,
            owner=self,
            session=session,
        )
        if ech_config is not None:
            sslobj.set_ech_config(ech_config)
        self._sslobj = sslobj
        return self

    @property  # type: ignore[override]
    def context(self) -> SSLContext:
        """
        The SSLContext that is currently in use.
        """
        return self._sslobj.context

    @context.setter
    def context(self, context: SSLContext) -> None:
        self._sslobj.context = context

    @property  # type: ignore[override]
    def session(self) -> SSLSession | None:
        return self._sslobj.session

    @session.setter
    def session(self, session: SSLSession | None) -> None:
        self._sslobj.session = session

    @property
    def session_reused(self) -> bool:
        """Was the client session reused during handshake"""
        return self._sslobj.session_reused

    @property
    def server_side(self) -> bool:
        """Whether this is a server-side socket."""
        return self._sslobj.server_side

    @property
    def server_hostname(self) -> str | None:
        """
        The currently set server hostname (for SNI), or ``None`` if no
        server hostname is set.
        """
        return self._sslobj.server_hostname

    @property
    def outer_server_hostname(self) -> str | None:
        return self._sslobj.get_ech_status()[2]

    def read(
        self, len: int = 1024, buffer: WritableBuffer | None = None
    ) -> bytes:
        """
        Read up to 'len' bytes from the SSL object and return them.

        If 'buffer' is provided, read into this buffer and return the
        number of bytes read.
        """
        return self._sslobj.read(len, buffer)

    def write(self, data: ReadableBuffer) -> int:
        """
        Write 'data' to the SSL object and return the number of bytes
        written.

        The 'data' argument must support the buffer interface.
        """
        return self._sslobj.write(data)

    @overload
    def getpeercert(
        self, binary_form: Literal[False] = False
    ) -> PeerCertRetDictType | None: ...

    @overload
    def getpeercert(self, binary_form: Literal[True]) -> bytes | None: ...

    @overload
    def getpeercert(self, binary_form: bool) -> PeerCertRetType: ...

    def getpeercert(self, binary_form: bool = False) -> PeerCertRetType:
        """
        Returns a formatted version of the data in the certificate provided
        by the other end of the SSL channel.

        Return None if no certificate was provided, {} if a certificate was
        provided, but not validated.
        """
        return self._sslobj.getpeercert(binary_form)

    def get_verified_chain(self) -> list[bytes]:
        """
        Returns verified certificate chain provided by the other end of the
        SSL channel as a list of DER-encoded bytes.
        """
        chain = self._sslobj.get_verified_chain()
        if chain is None:
            return []
        return chain

    def get_unverified_chain(self) -> list[bytes]:
        """
        Returns raw certificate chain provided by the other end of the SSL
        channel as a list of DER-encoded bytes.
        """
        chain = self._sslobj.get_unverified_chain()
        if chain is None:
            return []
        return chain

    def set_ech_config(self, ech_config: ReadableBuffer) -> None:
        self._sslobj.set_ech_config(ech_config)

    def get_ech_retry_config(self) -> bytes:
        return self._sslobj.get_ech_retry_config()

    def get_ech_status(self) -> ECHStatus:
        return self._sslobj.get_ech_status()[0]

    def selected_npn_protocol(self) -> str | None:
        """
        Return the currently selected NPN protocol as a string, or ``None``
        if a next protocol was not negotiated or if NPN is not supported by one
        of the peers.
        """
        return self._sslobj.selected_npn_protocol()

    def selected_alpn_protocol(self) -> str | None:
        """
        Return the currently selected ALPN protocol as a string, or ``None``
        if a next protocol was not negotiated or if ALPN is not supported by
        one of the peers.
        """
        return self._sslobj.selected_alpn_protocol()

    def cipher(self) -> tuple[str, str, int] | None:
        """
        Return the currently selected cipher as a 3-tuple
        ``(name, ssl_version, secret_bits)``.
        """
        return self._sslobj.cipher()

    def shared_ciphers(self) -> list[tuple[str, str, int]] | None:
        """
        Return a list of ciphers shared by the client during the handshake or
        None if this is not a valid server connection.
        """
        return self._sslobj.shared_ciphers()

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
        self._sslobj.do_handshake()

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
        return self._sslobj.get_channel_binding(cb_type)

    def version(self) -> str | None:
        """
        Return a string identifying the protocol version used by the
        current SSL channel.
        """
        return self._sslobj.version()

    def group(self) -> str | None:
        return self._sslobj.group()

    def verify_client_post_handshake(self) -> None:
        raise NotImplementedError("Post handshake auth is not supported")
