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

import abc
import typing
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

from cryptography import x509

from simple_tls.codec import Parser, Writer
from simple_tls.tls.constants import CipherSuite, TLSVersion
from simple_tls.tls.enums import Protocol
from simple_tls.tls.utils import Buffer, utcnow

DEFAULT_TIMEOUT = 1 * 24 * 60 * 60


@dataclass(frozen=True, slots=True, kw_only=True)
class TLSSession:
    is_server: bool
    """indicate this session was create by server side"""
    version: TLSVersion
    """TLS version"""
    cipher_suite: CipherSuite
    """selected cipher suite"""
    protocol: Protocol = Protocol.TLS
    """protocol used for the connection"""
    secret: bytes = b""
    """secret is master secret for TLSv1.2 below and resumption secret
    for TLSv1.3 above"""
    not_resumable: bool = True
    """indicate whether this session is resumable"""

    session_id: bytes = b""
    """session id"""
    ticket: bytes = b""
    """ticket"""
    early_alpn: bytes | None = None
    """negotiated ALPN for early data purpose"""
    has_alps: bool = False
    """indicates whether ALPS was negotiated in this session"""
    local_alps: bytes = b""
    """local ALPS"""
    peer_alps: bytes = b""
    """peer ALPS"""
    extended_master_secret: bool = False
    """extended master secret negotiated for TLSv1.2 below"""
    ticket_max_early_data: int = 0
    """max early data size can be send after ClientHello for TLSv1.3"""
    ticket_age_add: int = 0
    """age added"""
    time: datetime = field(default_factory=utcnow)
    """time issued"""
    timeout: timedelta = field(
        default_factory=lambda: timedelta(seconds=DEFAULT_TIMEOUT)
    )
    """timeout"""

    peer_cert_chain: Sequence[x509.Certificate] | None = None
    """peer's certificates"""
    verified_cert_chain: Sequence[x509.Certificate] | None = None
    """successfully verified certificates"""
    peer_ocsp: bytes | None = None
    """OCSP Response"""

    def reset(self) -> TLSSession:
        return self.replace(ticket=b"", secret=b"")

    def rebase_time(self) -> TLSSession:
        now = utcnow()
        timeout = self.remaining_timeout()
        return self.replace(time=now, timeout=timeout)

    def set_timeout(self, timeout: int = DEFAULT_TIMEOUT) -> TLSSession:
        delta = timedelta(seconds=timeout)
        if self.timeout > delta:
            return self.replace(timeout=delta)
        return self

    def renew_timeout(self, timeout: int = DEFAULT_TIMEOUT) -> TLSSession:
        now = utcnow()
        remaining = self.remaining_timeout()
        delta = max(remaining, timedelta(seconds=timeout))
        return self.replace(time=now, timeout=delta)

    def remaining_timeout(self) -> timedelta:
        now = utcnow()
        if self.time > now:
            return timedelta(0)
        return max(timedelta(0), self.timeout - (now - self.time))

    def time_valid(self) -> bool:
        now = utcnow()
        not_valid_before = self.time
        not_valid_after = not_valid_before + self.timeout
        return now >= not_valid_before and now <= not_valid_after

    def obfuscated_age(self) -> int:
        ticket_age = int((utcnow() - self.time).total_seconds() * 1000)
        return (ticket_age + self.ticket_age_add) % (1 << 32)

    def replace(self, **kwargs: typing.Any) -> TLSSession:
        return replace(self, **kwargs)

    @classmethod
    def from_bytes(cls, data: bytes) -> TLSSession:
        parser = Parser(data)

        is_server = bool(parser.read_int(1))
        version = TLSVersion(parser.read_int(2))
        cipher_suite = CipherSuite(parser.read_int(2))
        protocol = Protocol(parser.read_int(1))
        secret = parser.read_prefixed_bytes(2)

        session_id = parser.read_prefixed_bytes(2)
        ticket = parser.read_prefixed_bytes(2)
        early_alpn = parser.read_prefixed_bytes(2) or None
        has_alps = bool(parser.read_int(1))
        local_alps = parser.read_prefixed_bytes(2)
        peer_alps = parser.read_prefixed_bytes(2)
        extended_master_secret = bool(parser.read_int(1))
        ticket_max_early_data = parser.read_int(4)
        ticket_age_add = parser.read_int(4)
        time = datetime.fromtimestamp(
            float(parser.read_int(8)), tz=timezone.utc
        )
        timeout = timedelta(seconds=parser.read_int(8))

        return TLSSession(
            protocol=protocol,
            is_server=is_server,
            not_resumable=False,
            version=version,
            cipher_suite=cipher_suite,
            secret=secret,
            session_id=session_id,
            ticket=ticket,
            early_alpn=early_alpn,
            has_alps=has_alps,
            local_alps=local_alps,
            peer_alps=peer_alps,
            extended_master_secret=extended_master_secret,
            time=time,
            timeout=timeout,
            ticket_age_add=ticket_age_add,
            ticket_max_early_data=ticket_max_early_data,
        )

    def to_bytes(self) -> bytes:
        writer = Writer()

        writer.write_int(int(self.is_server), 1)
        writer.write_int(self.version, 2)
        writer.write_int(self.cipher_suite, 2)
        writer.write_int(self.protocol.value, 1)
        writer.write_prefixed_bytes(self.secret, 2)

        writer.write_prefixed_bytes(self.session_id, 2)
        writer.write_prefixed_bytes(self.ticket, 2)
        writer.write_prefixed_bytes(self.early_alpn or b"", 2)
        writer.write_int(int(self.has_alps), 1)
        writer.write_prefixed_bytes(self.local_alps, 2)
        writer.write_prefixed_bytes(self.peer_alps, 2)
        writer.write_int(int(self.extended_master_secret), 1)
        writer.write_int(int(self.ticket_max_early_data), 4)
        writer.write_int(int(self.ticket_age_add), 4)
        writer.write_int(int(self.time.timestamp()), 8)
        writer.write_int(int(self.timeout.total_seconds()), 8)

        return writer.tobytes()


@dataclass(frozen=True)
class TicketContext:
    """Details extracted from the current connection."""

    server_name: bytes | None
    cipher_suite: CipherSuite
    protocol_version: int


class TicketAEAD(typing.Protocol):
    """Protocol-agnostic ticket AEAD interface"""

    @abc.abstractmethod
    def seal(self, plaintext: bytes, context: TicketContext) -> Buffer | None:
        """Encrypts raw session bytes into an opaque ticket payload."""
        ...

    @abc.abstractmethod
    def open(self, ticket: bytes, context: TicketContext) -> Buffer | None:
        """Decrypts ticket payload back into raw session bytes."""
        ...
