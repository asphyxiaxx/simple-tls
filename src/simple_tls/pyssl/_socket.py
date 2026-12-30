from __future__ import annotations

import errno
import ssl as _ssl
from socket import SO_TYPE, SOCK_STREAM, SOL_SOCKET, socket
from typing import TYPE_CHECKING, Any, Literal, cast, overload

from ._constants import CHANNEL_BINDING_TYPES, ECHStatus
from ._exceptions import SSLEOFError, SSLError
from ._utils import (
    PeerCertRetDictType,
    PeerCertRetType,
    ReadableBuffer,
    WritableBuffer,
    check_sslobject_params,
)

if TYPE_CHECKING:
    from socket import _Address, _RetAddress

    from ._connection import SSLConnection
    from ._context import SSLContext
    from ._session import SSLSession


class SSLSocket(_ssl.SSLSocket):
    _context: SSLContext
    _sslobj: SSLConnection | None
    _session: SSLSession | None
    _ech_config: bytes | None
    _connected: bool
    _closed: bool
    _pending_write: bytearray
    server_side: bool
    server_hostname: str | None
    do_handshake_on_connect: bool
    suppress_ragged_eofs: bool

    @classmethod
    def _create(
        cls,
        sock: socket,
        server_side: bool = False,
        do_handshake_on_connect: bool = True,
        suppress_ragged_eofs: bool = True,
        server_hostname: str | bytes | None = None,
        context: SSLContext | None = None,
        session: SSLSession | None = None,
        ech_config: bytes | None = None,
    ) -> SSLSocket:
        if sock.getsockopt(SOL_SOCKET, SO_TYPE) != SOCK_STREAM:
            raise NotImplementedError("only stream sockets are supported")
        if context is None:
            raise ValueError("context not provided")

        check_sslobject_params(
            server_side=server_side,
            context=context,
            server_hostname=server_hostname,
            session=session,
            ech_config=ech_config,
        )

        sock_timeout = sock.gettimeout()
        kwargs = dict(
            family=sock.family,
            type=sock.type,
            proto=sock.proto,
            fileno=sock.fileno(),
        )
        self = cls.__new__(cls, **kwargs)
        socket.__init__(self, **kwargs)
        sock.detach()

        # Now SSLSocket is responsible for closing the file descriptor.
        try:
            self._context = context
            self._session = session
            self._ech_config = ech_config
            self._closed = False
            self._sslobj = None
            self._pending_write = bytearray()
            self.server_side = server_side
            self.server_hostname = context._encode_hostname(server_hostname)
            self.do_handshake_on_connect = do_handshake_on_connect
            self.suppress_ragged_eofs = suppress_ragged_eofs

            # See if we are connected
            try:
                self.getpeername()
            except OSError as e:
                if e.errno != errno.ENOTCONN:
                    raise

                connected = False
                blocking = self.getblocking()
                self.setblocking(False)
                try:
                    notconn_pre_handshake_data = self.recv(1)
                except OSError as e2:
                    # EINVAL occurs for recv(1) on non-connected on unix
                    # sockets.
                    if e2.errno not in (errno.ENOTCONN, errno.EINVAL):
                        raise
                    notconn_pre_handshake_data = b""

                self.setblocking(blocking)

                if notconn_pre_handshake_data:
                    # This prevents pending data sent to the socket before it
                    # was closed from escaping to the caller who could
                    # otherwisepresume it came through a successful TLS
                    # connection.
                    reason = (
                        "Closed before TLS handshake with data in recv buffer."
                    )
                    # notconn_pre_handshake_data_error
                    err = SSLError(e.errno, reason)
                    # Add the SSLError attributes that _ssl.c always adds.
                    err.reason = reason
                    err.library = ""
                    try:
                        raise err
                    finally:
                        # Explicitly break the reference cycle.
                        err = None  # type: ignore
            else:
                connected = True

            # Must come after setblocking() calls.
            self.settimeout(sock_timeout)
            self._connected = connected

            if connected:
                self._sslobj = self._context._wrap_socket(
                    sock=self,
                    server_side=server_side,
                    server_hostname=self.server_hostname,
                    owner=self,
                    session=self._session,
                )
                if self._ech_config is not None:
                    self._sslobj.set_ech_config(self._ech_config)
                if do_handshake_on_connect:
                    timeout = self.gettimeout()
                    if timeout == 0.0:
                        # non-blocking
                        raise ValueError(
                            "do_handshake_on_connect should not be specified "
                            "for non-blocking sockets"
                        )
                    self.do_handshake()
        except:
            try:
                self.close()
            except OSError:
                pass
            raise

        return self

    @property  # type: ignore[override]
    def context(self) -> SSLContext:
        """
        The SSLContext that is currently in use.
        """
        return self._context

    @context.setter
    def context(self, context: SSLContext) -> None:
        if self._sslobj is None:
            raise TypeError("set context on closed socket")
        self._context = context
        self._sslobj.context = context

    @property  # type: ignore[override]
    def session(self) -> SSLSession | None:
        if self._sslobj is not None:
            return self._sslobj.session
        return None

    @session.setter
    def session(self, session: SSLSession | None) -> None:
        self._session = session
        if self._sslobj is not None:
            self._sslobj.session = session

    @property
    def session_reused(self) -> bool | None:
        if self._sslobj is not None:
            return self._sslobj.session_reused
        return None

    @property
    def outer_server_hostname(self) -> str | None:
        if self._sslobj is not None:
            return self._sslobj.get_ech_status()[2]
        return None

    def dup(self) -> SSLSocket:
        raise NotImplementedError(
            f"Can't dup() {self.__class__.__name__} instances"
        )

    def _checkClosed(self, msg: Any | None = None) -> None:  # noqa: N802
        # raise an exception here if you wish to check for spurious closes
        pass

    def _check_connected(self) -> None:
        if not self._connected:
            # getpeername() will raise ENOTCONN if the socket is really
            # not connected; note that we can be connected even without
            # _connected being set, e.g. if connect() first returned
            # EAGAIN.
            self.getpeername()

    def read(
        self, len: int = 1024, buffer: WritableBuffer | None = None
    ) -> bytes:
        """
        Read up to 'len' bytes and return them.
        Return zero-length string on EOF.
        """
        self._checkClosed()
        if self._sslobj is None:
            raise ValueError("Read on closed or unwrapped SSL socket.")

        try:
            return self._sslobj.read(len, buffer)
        except SSLEOFError:
            if self.suppress_ragged_eofs:
                if buffer is None:
                    return b""
                return 0  # type: ignore
            raise

    def write(self, data: ReadableBuffer) -> int:
        """
        Write 'data' to the underlying SSL channel.  Returns
        number of bytes of 'data' actually transmitted.
        """
        self._checkClosed()
        if self._sslobj is None:
            raise ValueError("Write on closed or unwrapped SSL socket.")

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
        self._checkClosed()
        self._check_connected()

        if self._sslobj is not None:
            return self._sslobj.getpeercert(binary_form)
        return None

    def get_verified_chain(self) -> list[bytes]:
        if self._sslobj is not None:
            chain = self._sslobj.get_verified_chain()
            if chain is not None:
                return chain
        return []

    def get_unverified_chain(self) -> list[bytes]:
        if self._sslobj is not None:
            chain = self._sslobj.get_unverified_chain()
            if chain is not None:
                return chain
        return []

    def set_ech_config(self, ech_config: ReadableBuffer) -> None:
        self._ech_config = bytes(ech_config)
        if self._sslobj is not None:
            self._sslobj.set_ech_config(self._ech_config)

    def get_ech_retry_config(self) -> bytes | None:
        if self._sslobj is not None:
            return self._sslobj.get_ech_retry_config()
        return None

    def get_ech_status(self) -> ECHStatus | None:
        if self._sslobj is not None:
            return self._sslobj.get_ech_status()[0]
        return None

    def selected_npn_protocol(self) -> str | None:
        self._checkClosed()
        if self._sslobj is not None:
            return self._sslobj.selected_npn_protocol()
        return None

    def selected_alpn_protocol(self) -> str | None:
        self._checkClosed()
        if self._sslobj is not None:
            return self._sslobj.selected_alpn_protocol()
        return None

    def cipher(self) -> tuple[str, str, int] | None:
        self._checkClosed()
        if self._sslobj is not None:
            return self._sslobj.cipher()
        return None

    def shared_ciphers(self) -> list[tuple[str, str, int]] | None:
        self._checkClosed()
        if self._sslobj is not None:
            return self._sslobj.shared_ciphers()
        return None

    def compression(self) -> str | None:
        self._checkClosed()
        return None

    def group(self) -> str | None:
        if self._sslobj is not None:
            return self._sslobj.group()
        return None

    def send(self, data: ReadableBuffer, flags: int = 0) -> int:
        self._checkClosed()
        if self._sslobj is not None:
            if flags != 0:
                raise ValueError(
                    f"non-zero flags not allowed in calls to send() on "
                    f"{self.__class__}"
                )
            return self.write(data)
        else:
            return socket.send(self, data, flags)

    def sendall(self, data: ReadableBuffer, flags: int = 0) -> None:
        self._checkClosed()
        if self._sslobj is not None:
            if flags != 0:
                raise ValueError(
                    f"non-zero flags not allowed in calls to "
                    f"sendall() on {self.__class__}"
                )
            count = 0
            with memoryview(data) as view, view.cast("B") as byte_view:
                amount = len(byte_view)
                while count < amount:
                    v = self.send(byte_view[count:])
                    count += v
        else:
            return socket.sendall(self, data, flags)

    def sendfile(
        self, file: Any, offset: int = 0, count: int | None = None
    ) -> int:
        """
        Send a file, possibly by using os.sendfile() if this is a
        clear-text socket.  Return the total number of bytes sent.
        """
        raise NotImplementedError

    def recv(self, buflen: int = 1024, flags: int = 0) -> bytes:
        self._checkClosed()
        if self._sslobj is not None:
            if flags != 0:
                raise ValueError(
                    f"non-zero flags not allowed in calls to recv() on "
                    f"{self.__class__}"
                )
            return self.read(buflen)
        else:
            return socket.recv(self, buflen, flags)

    def recv_into(
        self,
        buffer: WritableBuffer,
        nbytes: int | None = None,
        flags: int = 0,
    ) -> int:
        self._checkClosed()

        if nbytes is None:
            if buffer is not None:
                with memoryview(buffer) as view:
                    nbytes = view.nbytes
                if not nbytes:
                    nbytes = 1024
            else:
                nbytes = 1024

        if self._sslobj is not None:
            if flags != 0:
                raise ValueError(
                    f"non-zero flags not allowed in calls to "
                    f"recv_into() on {self.__class__}"
                )
            return cast(int, self.read(nbytes, buffer))
        else:
            return socket.recv_into(self, buffer, nbytes, flags)

    def pending(self) -> int:
        self._checkClosed()
        if self._sslobj is not None:
            return self._sslobj.pending()
        return 0

    def unwrap(self) -> socket:
        if self._sslobj is not None:
            self._sslobj.shutdown()
            self._sslobj = None
            return self
        else:
            raise ValueError("No SSL wrapper around " + str(self))

    def verify_client_post_handshake(self) -> None:
        if self._sslobj is not None:
            raise NotImplementedError("Post handshake auth is not supported")
        else:
            raise ValueError("No SSL wrapper around " + str(self))

    def do_handshake(self, block: bool = False) -> None:
        self._check_connected()
        if self._sslobj is None:
            raise ValueError("No SSL wrapper around " + str(self))

        timeout = self.gettimeout()
        try:
            if timeout == 0.0 and block:
                self.settimeout(None)
            self._sslobj.do_handshake()
        finally:
            self.settimeout(timeout)

    @overload
    def _real_connect(
        self, addr: _Address, connect_ex: Literal[True]
    ) -> int: ...

    @overload
    def _real_connect(
        self, addr: _Address, connect_ex: Literal[False]
    ) -> None: ...

    @overload
    def _real_connect(
        self, addr: _Address, connect_ex: bool
    ) -> int | None: ...

    def _real_connect(self, addr: _Address, connect_ex: bool) -> int | None:
        if self.server_side:
            raise ValueError("can't connect in server-side mode")

        # Here we assume that the socket is client-side, and not
        # connected at the time of the call.  We connect it, then wrap it.
        if self._connected or self._sslobj is not None:
            raise ValueError("attempt to connect already-connected SSLSocket!")

        self._sslobj = self._context._wrap_socket(
            sock=self,
            server_side=False,
            server_hostname=self.server_hostname,
            owner=self,
            session=self._session,
        )
        try:
            if self._ech_config is not None:
                self._sslobj.set_ech_config(self._ech_config)
            if connect_ex:
                rc = socket.connect_ex(self, addr)
            else:
                rc = None
                socket.connect(self, addr)

            if not rc:
                self._connected = True
                if self.do_handshake_on_connect:
                    self.do_handshake()
            return rc

        except (OSError, ValueError):
            self._sslobj = None
            raise

    def connect(self, addr: _Address) -> None:
        """
        Connects to remote ADDR, and then wraps the connection in
        an SSL channel.
        """
        self._real_connect(addr, False)

    def connect_ex(self, addr: _Address) -> int:
        """
        Connects to remote ADDR, and then wraps the connection in
        an SSL channel.
        """
        return self._real_connect(addr, True)

    def accept(self) -> tuple[SSLSocket, _RetAddress]:
        """
        Accepts a new connection from a remote client, and returns
        a tuple containing that new connection wrapped with a server-side
        SSL channel, and the address of the remote client.
        """
        newsock, addr = socket.accept(self)
        newsock = self.context.wrap_socket(
            newsock,
            do_handshake_on_connect=self.do_handshake_on_connect,
            suppress_ragged_eofs=self.suppress_ragged_eofs,
            server_side=True,
        )
        return newsock, addr

    def get_channel_binding(self, cb_type: str = "tls-unique") -> bytes | None:
        if self._sslobj is not None:
            return self._sslobj.get_channel_binding(cb_type)
        if cb_type not in CHANNEL_BINDING_TYPES:
            raise ValueError(f"{cb_type} channel binding type not implemented")
        return None

    def version(self) -> str | None:
        if self._sslobj is not None:
            return self._sslobj.version()
        return None
