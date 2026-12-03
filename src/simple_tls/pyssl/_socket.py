from __future__ import annotations

import errno
import ssl as _ssl
from collections.abc import Callable
from socket import SO_TYPE, SOCK_STREAM, SOL_SOCKET, socket
from typing import TYPE_CHECKING, Any, Literal, cast, overload

from cryptography.hazmat.primitives import serialization

from simple_tls import tls
from simple_tls.crypto.utils import bytes_to_str, str_to_bytes

from ._constants import ECHStatus, Options
from ._exceptions import (
    SSLEOFError,
    SSLError,
    SSLWantReadError,
    SSLWantWriteError,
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
    from socket import _Address, _RetAddress

    from ._context import SSLContext


class SSLSocket(_ssl.SSLSocket):
    _context: SSLContext
    _sslobj: SSLConnection | None
    _session: SSLSession | None
    _connected: bool
    _closed: bool
    _pending_write: bytearray
    _sni_callback: SrvnmeCbType | None
    _peer_ech_configs: list[tls.ECHConfig] | None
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
        peer_ech_configs: ECHConfigListType | None = None,
    ) -> SSLSocket:
        if context is None:
            raise ValueError("context not provided")
        if sock.getsockopt(SOL_SOCKET, SO_TYPE) != SOCK_STREAM:
            raise NotImplementedError("only stream sockets are supported")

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
        self._context = context
        self._session = session
        self._closed = False
        self._sslobj = None
        self._pending_write = bytearray()
        self._sni_callback = context._sni_callback
        self._peer_ech_configs = load_ech_config_list(peer_ech_configs)
        self.server_side = server_side
        self.server_hostname = bytes_to_str(server_hostname)
        self.do_handshake_on_connect = do_handshake_on_connect
        self.suppress_ragged_eofs = suppress_ragged_eofs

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

        try:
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
                self._sslobj = SSLConnection(
                    configuration=config,
                    new_session_callback=new_session_callback,
                    client_hello_callback=client_hello_callback,
                )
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

    @property
    def session(self) -> SSLSession | None:  # type: ignore[override]
        return self._session

    @property
    def session_reused(self) -> bool | None:
        if self._sslobj is not None:
            return self._sslobj.session_reused
        return None

    @property
    def ech_status(self) -> ECHStatus:
        if self._sslobj is not None:
            return map_ech_status(self._sslobj.ech_status)
        return ECHStatus.NONE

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
            return self._drive_tls(self._sslobj.read, len, buffer)
        except (SSLEOFError, SSLZeroReturnError):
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
        return self._drive_tls(self._sslobj.write, data)

    def get_peer_ech_retry_configs(self) -> bytes | None:
        if self._sslobj is not None:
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
        self._checkClosed()
        self._check_connected()

        if self._sslobj is None:
            return None

        chain = self._sslobj.get_verified_chain()
        if chain:
            peercert = chain[0]
            if binary_form:
                return peercert.public_bytes(serialization.Encoding.DER)
            return parse_certificate(peercert)
        return None

    def get_verified_chain(self) -> list[bytes]:
        if self._sslobj is None:
            return []
        chain = self._sslobj.get_verified_chain()
        return [c.public_bytes(serialization.Encoding.DER) for c in chain]

    def get_unverified_chain(self) -> list[bytes]:
        if self._sslobj is None:
            return []
        chain = self._sslobj.get_peer_cert_chain()
        return [c.public_bytes(serialization.Encoding.DER) for c in chain]

    def selected_npn_protocol(self) -> str | None:
        self._checkClosed()
        if self._sslobj is not None:
            return bytes_to_str(self._sslobj.npn_negotiated)
        return None

    def selected_alpn_protocol(self) -> str | None:
        self._checkClosed()
        if self._sslobj is not None:
            return bytes_to_str(self._sslobj.alpn_negotiated)
        return None

    def cipher(self) -> tuple[str, str, int] | None:
        self._checkClosed()

        if self._sslobj is not None:
            cipher_suite = self._sslobj.cipher_suite
            if cipher_suite is not None:
                cipher = get_cipher_tuple(cipher_suite)
                assert cipher is not None
                return cipher
        return None

    def shared_ciphers(self) -> list[tuple[str, str, int]] | None:
        self._checkClosed()

        if self._sslobj is not None:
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
        self._checkClosed()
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
        self, buffer: WritableBuffer, nbytes: int | None = None, flags: int = 0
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
            return self.read(nbytes, buffer)  # type: ignore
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
            self._tls_send()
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
            self._drive_tls(self._sslobj.do_handshake)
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

        config = tls.TLSConfiguration(
            is_server=False,
            server_name=str_to_bytes(self.server_hostname),
            peer_ech_configs=self._peer_ech_configs,
            session=self.session.session if self.session is not None else None,
            **self._context._config_data(),
        )
        self._sslobj = SSLConnection(
            configuration=config,
            new_session_callback=self._new_session_handler,
        )

        try:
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
        raise NotImplementedError

    def version(self) -> str | None:
        if self._sslobj is not None:
            version = self._sslobj.protocol_version
            if version is not None:
                return get_version_name(version)
        return None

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

    def _drive_tls(self, func: Callable, *args: Any) -> Any:
        """
        Drive a TLS operation safely in non-blocking mode.
        """
        if self._pending_write:
            self._tls_send()

        assert not self._pending_write

        while True:
            try:
                result = func(*args)
                break
            except tls.TLSWantReadError:
                self._tls_send()
                self._tls_recv()
            except tls.TLSEOFError:
                raise SSLEOFError from None
            except tls.TLSZeroReturnError:
                raise SSLZeroReturnError from None
            except tls.TLSError as exc:
                self._tls_send()
                raise SSLError(exc) from exc

        self._tls_send()

        return result

    def _tls_send(self) -> None:
        """
        Flush pending TLS ciphertext to the underlying socket.
        Correctly handles partial writes.
        """
        sslobj = cast(SSLConnection, self._sslobj)

        # Flush previously unsent ciphertext
        while self._pending_write:
            try:
                sent = socket.send(self, self._pending_write)
            except BlockingIOError:
                raise SSLWantWriteError from None
            if sent == 0:
                raise SSLEOFError("socket closed during TLS write")
            del self._pending_write[:sent]

        # Drain new ciphertext from TLS BIO
        while True:
            data = sslobj.bio_read(65535)
            if not data:
                break

            total_sent = 0
            while total_sent < len(data):
                try:
                    sent = socket.send(self, data[total_sent:])
                except BlockingIOError:
                    self._pending_write.extend(data[total_sent:])
                    raise SSLWantWriteError() from None
                if sent == 0:
                    raise SSLEOFError("socket closed during TLS write")
                total_sent += sent

    def _tls_recv(self) -> None:
        """
        Read raw TLS ciphertext from socket and feed it into SSL BIO.
        """
        sslobj = cast(SSLConnection, self._sslobj)

        try:
            data = socket.recv(self, 65535)
        except BlockingIOError:
            raise SSLWantReadError() from None
        if not data:
            raise SSLEOFError("connection closed")
        sslobj.bio_write(data)
