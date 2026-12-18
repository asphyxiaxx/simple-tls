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

import enum


class Protocol(int, enum.Enum):
    TLS = enum.auto()
    DTLS = enum.auto()
    QUIC = enum.auto()


class VerifyMode(int, enum.Enum):
    CERT_NONE = enum.auto()
    CERT_OPTIONAL = enum.auto()
    CERT_REQUIRED = enum.auto()


class Direction(int, enum.Enum):
    READ = enum.auto()
    WRITE = enum.auto()


class Epoch(int, enum.Enum):
    INITIAL = enum.auto()
    ZERO_RTT = enum.auto()
    HANDSHAKE = enum.auto()
    APPLICATION_DATA = enum.auto()


class Status(int, enum.Enum):
    OK = enum.auto()
    EARLY_RETURN = enum.auto()
    WRITE_CHANGE_CIPHER_SPEC = enum.auto()
    READ_CHANGE_CIPHER_SPEC = enum.auto()
    READ_END_OF_EARLY_DATA = enum.auto()
    READ_HANDSHAKE = enum.auto()
    PACK_FLIGHT = enum.auto()
    FLUSH_HANDSHAKE = enum.auto()


class Shutdown(int, enum.Enum):
    NONE = enum.auto()
    CLOSE_NOTIFY = enum.auto()
    ERROR = enum.auto()


class ClientHelloType(int, enum.Enum):
    UNENCRYPTED = enum.auto()
    INNER = enum.auto()
    OUTER = enum.auto()


class Symmetric(int, enum.Enum):
    NULL = enum.auto()
    RC4_128 = enum.auto()
    TRIPLE_DES_EDE_CBC = enum.auto()
    AES_128_CBC = enum.auto()
    AES_256_CBC = enum.auto()
    AES_128_GCM = enum.auto()
    AES_256_GCM = enum.auto()
    CHACHA20_POLY1305 = enum.auto()
    CHACHA20_DRAFT_00 = enum.auto()
    AES_128_CCM = enum.auto()
    AES_256_CCM = enum.auto()
    AES_128_CCM_8 = enum.auto()
    AES_256_CCM_8 = enum.auto()


class KeyExchange(int, enum.Enum):
    RSA = enum.auto()
    DHE = enum.auto()
    ECDHE = enum.auto()
    ECDHE_MLKEM = enum.auto()
    NONE = enum.auto()


class Authentication(int, enum.Enum):
    RSA = enum.auto()
    DSS = enum.auto()
    ECDSA = enum.auto()
    ANON = enum.auto()
    NONE = enum.auto()


class ECHStatus(int, enum.Enum):
    NONE = enum.auto()
    ACCEPTED = enum.auto()
    REJECTED = enum.auto()


class EarlyDataStatus(int, enum.Enum):
    NONE = enum.auto()
    ACCEPTED = enum.auto()
    REJECTED = enum.auto()


class State(int, enum.Enum):
    pass


class ClientState(State):
    START_CONNECT = enum.auto()
    ENTER_EARLY_DATA = enum.auto()
    ENTER_EARLY_DATA_COMPAT = enum.auto()
    READ_SERVER_HELLO = enum.auto()
    READ_SERVER_CERTIFICATE = enum.auto()
    READ_CERTIFICATE_STATUS = enum.auto()
    VERIFY_SERVER_CERTIFICATE = enum.auto()
    READ_SERVER_KEY_EXCHANGE = enum.auto()
    READ_CERTIFICATE_REQUEST = enum.auto()
    READ_SERVER_HELLO_DONE = enum.auto()
    SEND_CLIENT_CERTIFICATE = enum.auto()
    SEND_CLIENT_KEY_EXCHANGE = enum.auto()
    SEND_CLIENT_CERTIFICATE_VERIFY = enum.auto()
    SEND_CHANGE_CIPHER_SPEC = enum.auto()
    SEND_CLIENT_FINISHED = enum.auto()
    FINISH_FLIGHT = enum.auto()
    READ_SESSION_TICKET = enum.auto()
    PROCESS_CHANGE_CIPHER_SPEC = enum.auto()
    READ_SERVER_FINISHED = enum.auto()
    # TLSv1.3
    COMPAT_CSS_TLS13 = enum.auto()
    READ_HRR_TLS13 = enum.auto()
    SEND_SECOND_CLIENT_HELLO_TLS13 = enum.auto()
    READ_SERVER_HELLO_TLS13 = enum.auto()
    READ_ENCRYPTED_EXTENSIONS_TLS13 = enum.auto()
    READ_CERTIFICATE_REQUEST_TLS13 = enum.auto()
    READ_SERVER_CERTIFICATE_TLS13 = enum.auto()
    READ_SERVER_CERTIFICATE_VERIFY_TLS13 = enum.auto()
    READ_SERVER_FINISHED_TLS13 = enum.auto()
    SEND_END_OF_EARLY_DATA_TLS13 = enum.auto()
    SEND_CLIENT_ENCRYPTED_EXTENSIONS_TLS13 = enum.auto()
    SEND_CLIENT_CERTIFICATE_TLS13 = enum.auto()
    SEND_CLIENT_FINISHED_TLS13 = enum.auto()
    COMPLETE_SECOND_FLIGHT_TLS13 = enum.auto()
    # Finish handshake
    FINISH_CLIENT_HANDSHAKE = enum.auto()
    DONE = enum.auto()
    # Post handshake
    READ_POST_HANDSHAKE = enum.auto()
    PROCESS_UPDATE_TRAFFIC = enum.auto()
    COMPLETE_UPDATE_TRAFFIC = enum.auto()


class ServerState(State):
    START_ACCEPT = enum.auto()
    READ_CLIENT_HELLO = enum.auto()
    SELECT_PARAMETERS = enum.auto()
    SEND_SERVER_HELLO = enum.auto()
    SEND_SERVER_CERTIFICATE = enum.auto()
    SEND_SERVER_KEY_EXCHANGE = enum.auto()
    SEND_SERVER_HELLO_DONE = enum.auto()
    READ_CLIENT_CERTIFICATE = enum.auto()
    VERIFY_CLIENT_CERTIFICATE = enum.auto()
    READ_CLIENT_KEY_EXCHANGE = enum.auto()
    READ_CLIENT_CERTIFICATE_VERIFY = enum.auto()
    READ_CHANGE_CIPHER_SPEC = enum.auto()
    PROCESS_CHANGE_CIPHER_SPEC = enum.auto()
    READ_NEXT_PROTO = enum.auto()
    READ_CLIENT_FINISHED = enum.auto()
    SETUP_SESSION = enum.auto()
    SEND_SESSION_TICKET = enum.auto()
    SEND_CHANGE_CIPHER_SPEC = enum.auto()
    SEND_SERVER_FINISHED = enum.auto()
    # TLSv1.3
    SELECT_PARAMETERS_TLS13 = enum.auto()
    SEND_HELLO_RETRY_REQUEST_TLS13 = enum.auto()
    HRR_COMPAT_CSS_TLS13 = enum.auto()
    READ_SECOND_CLIENT_HELLO_TLS13 = enum.auto()
    SEND_SERVER_HELLO_TLS13 = enum.auto()
    SERVER_HELLO_COMPAT_CSS_TLS13 = enum.auto()
    SEND_ENCRYPTED_EXTENSIONS_TLS13 = enum.auto()
    SEND_SERVER_FINISHED_TLS13 = enum.auto()
    READ_SECOND_CLIENT_FLIGHT_TLS13 = enum.auto()
    PROCESS_END_OF_EARLY_DATA_TLS13 = enum.auto()
    READ_CLIENT_ENCRYPTED_EXTENSIONS_TLS13 = enum.auto()
    READ_CLIENT_CERTIFICATE_TLS13 = enum.auto()
    READ_CLIENT_CERTIFICATE_VERIFY_TLS13 = enum.auto()
    READ_CLIENT_FINISHED_TLS13 = enum.auto()
    SETUP_SESSION_TLS13 = enum.auto()
    SEND_NEWSESSION_TICKET_TLS13 = enum.auto()
    # Finish handshake
    FINISHED_SERVER_HANDSHAKE = enum.auto()
    DONE = enum.auto()
    # Post handshake
    READ_POST_HANDSHAKE = enum.auto()
    PROCESS_UPDATE_TRAFFIC = enum.auto()
    COMPLETE_UPDATE_TRAFFIC = enum.auto()
