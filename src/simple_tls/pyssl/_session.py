from __future__ import annotations

import hashlib
import os
from typing import TYPE_CHECKING, Any

from simple_tls import tls
from simple_tls.crypto.utils import int_to_bytes

if TYPE_CHECKING:
    from ._context import SSLContext


class TicketAEAD:
    def __init__(self) -> None:
        self._sessions: dict[bytes, bytes] = {}

    def seal(self, plaintext: bytes, _: Any) -> bytes:
        ticket = os.urandom(32)
        self._sessions[ticket] = plaintext
        return ticket

    def open(self, ticket: bytes, _: Any) -> bytes | None:
        try:
            return self._sessions[ticket]
        except KeyError:
            return None


class SSLSession:
    def __init__(self, context: SSLContext, session: tls.TLSSession) -> None:
        if not isinstance(session, tls.TLSSession):
            raise TypeError("session must be TLSSession object")

        self._context = context
        self._session = session.set_timeout(7200)

    @property
    def context(self) -> SSLContext:
        return self._context

    @property
    def raw(self) -> tls.TLSSession:
        return self._session

    @property
    def has_ticket(self) -> bool:
        """
        Indicates whether the session was established using a TLS session
        ticket (stateless session resumption, as defined in RFC 5077 / TLS 1.3)
        rather than a traditional stateful session ID.
        """
        return bool(self._session.ticket)

    @property
    def id(self) -> bytes:
        session = self._session
        h = hashlib.blake2b(digest_size=16)

        for part in (
            session.is_server,
            session.version,
            session.cipher_suite,
            session.protocol,
            session.extended_master_secret,
            session.session_id,
            session.ticket,
        ):
            if isinstance(part, int):
                h.update(int_to_bytes(part))
            else:
                h.update(len(part).to_bytes(2, "big"))
                h.update(part)

        return h.digest()

    @property
    def ticket_lifetime_hint(self) -> int:
        """
        The server's suggested lifetime for the session ticket, measured in
        seconds.
        """
        return int(self._session.timeout.total_seconds())

    @property
    def time(self) -> int:
        """The creation timestamp of the session."""
        return int(self._session.time.timestamp())

    @property
    def timeout(self) -> int:
        """The maximum timeout duration for the session."""
        return int(self._session.timeout.total_seconds())

    def __eq__(self, other: object) -> bool:
        if isinstance(other, SSLSession):
            return self.id == other.id
        return NotImplemented
