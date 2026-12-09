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

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import cast

from simple_tls.codec import Parser, Writer
from simple_tls.crypto import hpke
from simple_tls.crypto.constant_time import compare_digest
from simple_tls.crypto.utils import (
    bytes_to_int,
    get_random_bytes,
    int_to_bytes,
)
from simple_tls.tls.alerts import (
    Alert,
    AlertDecodeError,
    AlertDecryptError,
    AlertHandshakeFailure,
    AlertIllegalParameter,
    AlertInappropriateFallback,
    AlertInternalError,
    AlertMissingExtension,
    AlertNoApplicationProtocol,
    AlertProtocolVersion,
    AlertUnexpectedMessage,
    AlertUnsupportedExtension,
)
from simple_tls.tls.config import Credential, ECHKey, TLSConfiguration
from simple_tls.tls.constants import (
    TLS11_DOWNGRADE_SENTINEL,
    TLS12_DOWNGRADE_SENTINEL,
    TLS13_HRR_SENTINEL,
    TLS13_SERVER_CONTEXT_STRING,
    AlertDescription,
    Authentication,
    CipherSuite,
    ClientCertificateType,
    Compression,
    ECCurveType,
    ECHClientHelloType,
    ECPointFormat,
    ExtensionType,
    HandshakeType,
    KeyExchange,
    KeyUpdateMessageType,
    NamedGroup,
    PSKKeyExchangeMode,
    SignatureScheme,
    Symmetric,
    TLSVersion,
)
from simple_tls.tls.enums import (
    Direction,
    EarlyDataStatus,
    ECHStatus,
    Epoch,
    ServerState,
    Status,
    VerifyMode,
)
from simple_tls.tls.extensions import (
    ALPNClientExtension,
    ALPNServerExtension,
    ALPSClientExtension,
    ALPSExtension,
    CompressedCertificateExtension,
    CookieExtension,
    EarlyDataExtension,
    EarlyDataServerExtension,
    ECHClientExtension,
    ECHHRRExtension,
    ECHOuterExtension,
    ECHServerExtension,
    ECPointFormatsExtension,
    EncryptThenMacExtension,
    ExtendedMasterSecretExtension,
    Extensions,
    KeyShareClientExtension,
    KeyShareEntry,
    KeyShareHRRExtension,
    KeyShareServerExtension,
    NPNClientExtension,
    NPNServerExtension,
    PostHandshakeAuthExtension,
    PSKClientExtension,
    PSKIdentity,
    PSKKeyExchangeModesExtension,
    PSKServerExtension,
    RenegotiationInfoExtension,
    SessionTicketExtension,
    SignatureAlgorithmsExtension,
    SNIClientExtension,
    SNIServerExtension,
    SupportedGroupsClientExtension,
    SupportedVersionsClientExtension,
    SupportedVersionsServerExtension,
)
from simple_tls.tls.handshake import ECHContext, Handshake, TLSHandshake
from simple_tls.tls.key import (
    DSA_SIGNATURE_SCHEMES,
    ECDSA_SIGNATURE_SCHEMES,
    EDDSA_SIGNATURE_SCHEMES,
    RSA_SIGNATURE_SCHEMES,
    RSAPrivateKey,
    load_certificate_public_key,
)
from simple_tls.tls.keyexchange import (
    BaseKeyExchange,
    DHParameters,
    ECDHKeyExchange,
    FFDHKeyExchange,
    get_key_exchange,
)
from simple_tls.tls.messages import (
    CertificateRequest,
    CertificateRequestTLS12,
    CertificateRequestTLS13,
    CertificateVerify,
    CertificateVerifyTLS12,
    ClientHello,
    ClientKeyExchange,
    EncryptedExtensions,
    EndOfEarlyData,
    Finished,
    KeyUpdate,
    NewSessionTicket,
    NewSessionTicketTLS13,
    NextProtocol,
    ServerHello,
    ServerHelloDone,
    ServerKeyExchange,
)
from simple_tls.tls.session import TicketContext, TLSSession
from simple_tls.tls.utils import KeySchedule, negotiate

_PreSharedKey = tuple[PSKIdentity, bytes]

ClientHelloCallback = Callable[["ClientHelloInfo", "HandshakeContext"], None]


@dataclass(frozen=True)
class ClientHelloInfo:
    """Details extracted from the client's ClientHello message."""

    server_name: bytes | None
    """The server name offered."""

    public_server_name: bytes | None
    """The outer SNI extension value from `ClientHelloOuter`."""

    ech_server_name: bytes | None
    """The `public_name` defined within the selected `ECHConfig` structure"""

    cipher_suites: Sequence[int]
    """List of cryptographic cipher suites offered by the client."""

    protocol_version: int
    """The legacy TLS record layer protocol version."""

    supported_versions: Sequence[int] | None
    """List of supported TLS protocol versions offered."""

    signature_schemes: Sequence[int] | None
    """List of supported cryptographic signature algorithms offered."""

    supported_groups: Sequence[int] | None
    """List of supported key exchange groups or elliptic curves offered"""

    alpn_protocols: Sequence[bytes] | None
    """List of supported ALPN protocols offered"""


@dataclass
class HandshakeContext:
    """Mutable interface for configuring handshake settings per SNI."""

    credential: Credential | None
    """Set the certificate and private key for this connection."""

    verify_mode: VerifyMode
    """Override client certificate verification"""

    alpn_protocol: bytes | None = None
    """Set the ALPN protocol for this connection"""

    ack_server_name: bool = True
    """Whether to send an empty `server_name` extension.

    True: send empty `server_name` extension when client offered `server_name`.
    False: omit empty `server_name` extension.
    """

    alert_description: int | None = None
    """TLS alert description code to abort the handshake with."""


class TLSHandshakeServer(TLSHandshake):
    is_server = True

    def __init__(
        self,
        *,
        configuration: TLSConfiguration,
        client_hello_callback: ClientHelloCallback | None = None,
    ) -> None:
        super().__init__(configuration)

        # Configuration
        self._client_hello_callback = client_hello_callback
        self._verify_mode: VerifyMode = configuration.verify_mode
        self._dh_parameters: DHParameters | None = configuration.dh_parameters
        self._ech_keys: tuple[ECHKey, ...] = (
            tuple(configuration.ech_keys)
            if configuration.ech_keys is not None
            else ()
        )
        self._enable_etm: bool = configuration.encrypt_then_mac
        self._enable_ems: bool = configuration.extended_master_secret
        self._enable_pha: bool = configuration.post_handshake_auth
        self._enable_early_data: bool = configuration.early_data
        self._ticket_max_early_data: int = configuration.max_early_data_size

        # Handshake & connection state
        self._state = ServerState.START_ACCEPT
        self._extensions_recv: set[int] = set()
        self._server_version: int | None = None
        self._public_server_name: bytes | None = None
        self._ack_server_name: bool = False
        self._cookie: bytes | None = None
        self._group: NamedGroup | None = None
        self._group_hrr: NamedGroup | None = None
        self._psk_index: int | None = None
        self._npn_expected: bool = False
        self._ticket_expected: bool = False
        self._certificate_requested: bool = False
        self._post_handshake_auth: bool = False
        self._credential: Credential | None = configuration.credential
        self._pre_shared_key: _PreSharedKey | None = None
        self._key_exchange: BaseKeyExchange | None = None
        self._ech_context: ECHContext | None = None
        self._signing_signature_scheme: SignatureScheme | None = None
        self._certificate_compression: int | None = None

        # Peer state
        self._peer_cipher_suites: tuple[int, ...] | None = None
        self._peer_signature_schemes: tuple[int, ...] | None = None
        self._peer_supported_groups: tuple[int, ...] | None = None
        self._peer_key: bytes | None = None

        # ruff: disable[E501]
        self._handle_dispatch = {
            ServerState.START_ACCEPT: self._do_start_accept,
            ServerState.READ_CLIENT_HELLO: self._do_read_client_hello,
            ServerState.SELECT_PARAMETERS: self._do_select_parameters,
            ServerState.SEND_SERVER_HELLO: self._do_send_server_hello,
            ServerState.SEND_SERVER_CERTIFICATE: self._do_send_server_certificate,
            ServerState.SEND_SERVER_KEY_EXCHANGE: self._do_send_server_key_exchange,
            ServerState.SEND_SERVER_HELLO_DONE: self._do_send_server_hello_done,
            ServerState.READ_CLIENT_CERTIFICATE: self._do_read_client_certificate,
            ServerState.VERIFY_CLIENT_CERTIFICATE: self._do_verify_client_certificate,
            ServerState.READ_CLIENT_KEY_EXCHANGE: self._do_read_client_key_exchange,
            ServerState.READ_CLIENT_CERTIFICATE_VERIFY: self._do_read_client_certificate_verify,
            ServerState.READ_CHANGE_CIPHER_SPEC: self._do_read_change_cipher_spec,
            ServerState.PROCESS_CHANGE_CIPHER_SPEC: self._do_process_change_cipher_spec,
            ServerState.READ_NEXT_PROTO: self._do_read_next_proto,
            ServerState.READ_CLIENT_FINISHED: self._do_read_client_finished,
            ServerState.SEND_SESSION_TICKET: self._do_send_session_ticket,
            ServerState.SEND_CHANGE_CIPHER_SPEC: self._do_send_change_cipher_spec,
            ServerState.SEND_SERVER_FINISHED: self._do_send_server_finished,
            # TLSv1.3
            ServerState.SELECT_PARAMETERS_TLS13: self._do_select_parameters_tls13,
            ServerState.SEND_HELLO_RETRY_REQUEST_TLS13: self._do_send_hello_retry_request_tls13,
            ServerState.HRR_COMPAT_CSS_TLS13: self._do_hrr_compat_ccs_tls13,
            ServerState.READ_SECOND_CLIENT_HELLO_TLS13: self._do_read_second_client_hello_tls13,
            ServerState.SEND_SERVER_HELLO_TLS13: self._do_send_server_hello_tls13,
            ServerState.SERVER_HELLO_COMPAT_CSS_TLS13: self._do_server_hello_compat_ccs_tls13,
            ServerState.SEND_ENCRYPTED_EXTENSIONS_TLS13: self._do_send_encrypted_extensions_tls13,
            ServerState.SEND_SERVER_FINISHED_TLS13: self._do_send_server_finished_tls13,
            ServerState.READ_SECOND_CLIENT_FLIGHT_TLS13: self._do_read_second_client_flight_tls13,
            ServerState.PROCESS_END_OF_EARLY_DATA_TLS13: self._do_process_end_of_early_data_tls13,
            ServerState.READ_CLIENT_ENCRYPTED_EXTENSIONS_TLS13: self._do_read_client_encrypted_extensions_tls13,
            ServerState.READ_CLIENT_CERTIFICATE_TLS13: self._do_read_client_certificate_tls13,
            ServerState.READ_CLIENT_CERTIFICATE_VERIFY_TLS13: self._do_read_client_certificate_verify_tls13,
            ServerState.READ_CLIENT_FINISHED_TLS13: self._do_read_client_finished_tls13,
            ServerState.SEND_NEWSESSION_TICKET_TLS13: self._do_send_new_session_ticket_tls13,
            # Finish handshake
            ServerState.FINISHED_SERVER_HANDSHAKE: self._do_finish_server_handshake,
            # Post handshake
            ServerState.READ_POST_HANDSHAKE: self._do_read_post_handshake,
            ServerState.PROCESS_UPDATE_TRAFFIC: self._do_process_update_traffic,
            ServerState.COMPLETE_UPDATE_TRAFFIC: self._do_complete_update_traffic,
        }
        # ruff: enable[E501]

    @property
    def done(self) -> bool:
        return self._state == ServerState.DONE

    @property
    def public_server_name(self) -> bytes | None:
        return self._public_server_name

    @property
    def ech_server_name(self) -> bytes | None:
        if self._ech_context is not None:
            return self._ech_context.public_name
        return None

    @property
    def peer_cipher_suites(self) -> tuple[int, ...] | None:
        return self._peer_cipher_suites

    def trigger_post_handshake(self) -> None:
        if not self.done:
            raise ValueError("handshake not complete")
        self._set_state(ServerState.READ_POST_HANDSHAKE)

    def send_key_update(self, message_type: int) -> None:
        if not self.done:
            raise ValueError("handshake not complete")
        self._write_key_update(message_type)
        self._set_state(ServerState.PROCESS_UPDATE_TRAFFIC)

    def _do_start_accept(self) -> Status:
        self._set_state(ServerState.READ_CLIENT_HELLO)
        return Status.OK

    def _do_read_client_hello(self) -> Status:
        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        client_hello = handshake.parse_as(ClientHello)
        inner_client_hello = self._decrypt_ech(client_hello)
        public_server_name = None
        ech_server_name = None

        if inner_client_hello is not None:
            assert self._ech_context is not None

            outer_sni_ext = client_hello.extensions.get(SNIClientExtension)
            if outer_sni_ext is not None:
                public_server_name = outer_sni_ext.hostname
                self._public_server_name = public_server_name
            ech_server_name = self._ech_context.public_name

            self.message_cb(Direction.READ, client_hello)
            handshake.set_message(inner_client_hello)
            client_hello = inner_client_hello

        self._server_random = get_random_bytes(32)
        self._client_random = client_hello.random

        if not TLSVersion.TLSv1 <= client_hello.version <= TLSVersion.TLSv1_2:
            raise AlertProtocolVersion("received unsupported protocol version")

        extensions = client_hello.extensions

        # Supported versions
        supported_vers_ext = extensions.get(SupportedVersionsClientExtension)
        if supported_vers_ext is not None:
            peer_supported_versions = tuple(supported_vers_ext.data)
            client_versions = peer_supported_versions
        else:
            if client_hello.version < self._minimum_version:
                raise AlertProtocolVersion("no supported protocol version")
            peer_supported_versions = None
            client_versions = tuple(
                range(client_hello.version, self._minimum_version - 1, -1)
            )

        supported_versions = range(
            self._maximum_version, self._minimum_version - 1, -1
        )
        version = negotiate(
            supported_versions,
            client_versions,
            AlertProtocolVersion("no supported protocol version"),
        )
        self._version = version
        self._server_version = min(TLSVersion.TLSv1_2, version)

        if (
            version < self._maximum_version
            and CipherSuite.TLS_FALLBACK_SCSV in client_hello.cipher_suites
        ):
            raise AlertInappropriateFallback("inappropriate fallback detected")

        # Compression methods
        if Compression.NULL not in client_hello.compression_methods or (
            version >= TLSVersion.TLSv1_3
            and len(client_hello.compression_methods) != 1
        ):
            raise AlertIllegalParameter("received invalid compression methods")

        # Cipher suites
        self._peer_cipher_suites = tuple(client_hello.cipher_suites)

        # Signature algorithms
        signature_algorithms_ext = extensions.get(SignatureAlgorithmsExtension)
        if signature_algorithms_ext is not None:
            self._peer_signature_schemes = tuple(signature_algorithms_ext.data)

        # Supported groups
        supported_groups_ext = extensions.get(SupportedGroupsClientExtension)
        if supported_groups_ext is not None:
            self._peer_supported_groups = tuple(supported_groups_ext.data)

        # SNI
        sni_ext = extensions.get(SNIClientExtension)
        if sni_ext is not None:
            self._server_name = sni_ext.hostname

        # ALPN protocols
        alpn_ext = extensions.get(ALPNClientExtension)
        if alpn_ext is not None:
            peer_alpn_protocols = tuple(alpn_ext.protocols)
        else:
            peer_alpn_protocols = None

        if self._client_hello_callback is not None:
            client_hello_info = ClientHelloInfo(
                server_name=self._server_name,
                public_server_name=public_server_name,
                ech_server_name=ech_server_name,
                cipher_suites=self._peer_cipher_suites,
                protocol_version=version,
                supported_versions=peer_supported_versions,
                signature_schemes=self._peer_signature_schemes,
                supported_groups=self._peer_supported_groups,
                alpn_protocols=peer_alpn_protocols,
            )
            hs_context = HandshakeContext(
                credential=self._credential,
                verify_mode=self._verify_mode,
            )
            self._client_hello_callback(client_hello_info, hs_context)

            if hs_context.alert_description is not None:
                try:
                    desc = AlertDescription(hs_context.alert_description)
                except ValueError:
                    raise AlertInternalError("unknown alert type provided")
                raise Alert(desc, "user triggered alert")

            # override current configuration
            self._credential = hs_context.credential
            self._verify_mode = hs_context.verify_mode
            self._alpn_protocol = hs_context.alpn_protocol

            if self._server_name is not None and hs_context.ack_server_name:
                self._ack_server_name = True
        else:
            if self._server_name is not None:
                self._ack_server_name = True

        if (
            self._alpn_protocol is None
            and self._alpn_protocols
            and peer_alpn_protocols is not None
        ):
            self._alpn_protocol = negotiate(
                self._alpn_protocols,
                peer_alpn_protocols,
                AlertNoApplicationProtocol("no supported ALPN protocols"),
            )

        if version >= TLSVersion.TLSv1_3:
            self._set_state(ServerState.SELECT_PARAMETERS_TLS13)
        else:
            self._set_state(ServerState.SELECT_PARAMETERS)
        return Status.OK

    def _do_select_parameters(self) -> Status:
        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._version is not None
        assert self._peer_cipher_suites is not None
        assert self._ech_status != ECHStatus.ACCEPTED

        version = self._version
        cipher_suites = self._cipher_suites
        peer_cipher_suites = self._peer_cipher_suites
        peer_supported_groups = self._peer_supported_groups

        if self._credential is not None:
            x509_cert = self._credential.certificate
            try:
                public_key = load_certificate_public_key(x509_cert)
            except (ValueError, TypeError) as exc:
                raise AlertInternalError(str(exc)) from None
            auth = self._get_pubkey_auth(public_key)
        else:
            x509_cert = None
            public_key = None
            auth = Authentication.ANON

        supported_kea: set[KeyExchange] = set()

        if self._credential is not None:
            supported_kea.add(KeyExchange.RSA)

        if self._dh_parameters is not None:
            supported_kea.add(KeyExchange.DHE)

        supported_groups = (
            supported_group
            for supported_group in self._supported_groups
            if supported_group.kea == KeyExchange.ECDHE
        )
        group = negotiate(supported_groups, peer_supported_groups)
        if group is not None:
            self._group = group
            supported_kea.add(KeyExchange.ECDHE)

        for cipher_suite in cipher_suites:
            if (
                cipher_suite.minimum_version
                <= version
                <= cipher_suite.maximum_version
                and cipher_suite.id in peer_cipher_suites
                and cipher_suite.kea in supported_kea
                and cipher_suite.auth == auth
            ):
                self._cipher_suite = cipher_suite
                break
        else:
            raise AlertHandshakeFailure("no supported cipher suite")

        if cipher_suite.auth != Authentication.ANON:
            assert x509_cert is not None
            assert public_key is not None

            public_key_oid = x509_cert.public_key_algorithm_oid
            if (
                version == TLSVersion.TLSv1_2
                and self._peer_signature_schemes is not None
            ):
                supported_sigschemes = self._filter_sigschemes(
                    version=version,
                    public_key=public_key,
                    public_key_oid=public_key_oid,
                    supported_sigschemes=self._signing_signature_schemes,
                )
                self._signing_signature_scheme = negotiate(
                    supported_sigschemes,
                    self._peer_signature_schemes,
                    AlertHandshakeFailure("no supported signature algorithm"),
                )
            else:
                self._verify_pubkey_oid(
                    version,
                    public_key_oid,
                    AlertHandshakeFailure("provided credential not supported"),
                )

        # RFC 8446 Section 4.1.3
        if version < self._maximum_version:
            if version == TLSVersion.TLSv1_2:
                sentinel = TLS12_DOWNGRADE_SENTINEL
            else:
                sentinel = TLS11_DOWNGRADE_SENTINEL
            self._server_random = self._server_random[:24] + sentinel

        client_hello = handshake.parse_as(ClientHello)

        # Process extension first
        extensions = client_hello.extensions
        self._process_extensions(extensions)

        ticket_ext = extensions.get(SessionTicketExtension)
        if ticket_ext is not None:
            session = self._decrypt_session(ticket_ext.ticket)
        else:
            session = None

        if session is not None:
            if (
                session.extended_master_secret
                and not self._extended_master_secret
            ):
                raise AlertHandshakeFailure(
                    "resumed EMS session without EMS extension"
                )
            elif (
                self._extended_master_secret
                and not session.extended_master_secret
            ):
                session = None

        if session is not None:
            assert session.secret

            self._session_reused = True
            self._ticket_expected = False
            self._session_id = client_hello.session_id
            self._setup_key(session.secret)
        else:
            self._session_reused = False
            self._ticket_expected = (
                ticket_ext is not None
                and self.configuration.ticket_aead is not None
            )
            self._session_id = get_random_bytes(32)
            session = self._get_new_session()
            session.session_id = self._session_id
            session.cipher_suite = cipher_suite
            self._certificate_requested = (
                self._verify_mode != VerifyMode.CERT_NONE
                and cipher_suite.auth != Authentication.ANON
            )

        self._session = session

        self.message_cb(Direction.READ, client_hello)
        self._next_handshake()

        self._set_state(ServerState.SEND_SERVER_HELLO)
        return Status.OK

    def _do_send_server_hello(self) -> Status:
        assert self._server_version is not None
        assert self._cipher_suite is not None

        server_hello = ServerHello(
            version=self._server_version,
            random=self._server_random,
            session_id=self._session_id,
            cipher_suite=self._cipher_suite.id,
            compression_method=Compression.NULL,
            extensions=self._get_extensions(),
        )
        self.message_cb(Direction.WRITE, server_hello)
        self._add_message(server_hello)

        if self._session_reused:
            self._set_state(ServerState.SEND_SESSION_TICKET)
        else:
            self._set_state(ServerState.SEND_SERVER_CERTIFICATE)
        return Status.OK

    def _do_send_server_certificate(self) -> Status:
        assert self._cipher_suite is not None

        if self._cipher_suite.auth == Authentication.ANON:
            self._set_state(ServerState.SEND_SERVER_KEY_EXCHANGE)
            return Status.OK

        assert self._credential is not None

        certificate = self._create_certificate(self._credential)
        self.message_cb(Direction.WRITE, certificate)
        self._add_message(certificate)

        self._set_state(ServerState.SEND_SERVER_KEY_EXCHANGE)
        return Status.OK

    def _do_send_server_key_exchange(self) -> Status:
        assert self._version is not None
        assert self._cipher_suite is not None

        cipher_suite = self._cipher_suite
        if cipher_suite.kea == KeyExchange.RSA:
            self._set_state(ServerState.SEND_SERVER_HELLO_DONE)
            return Status.OK

        version = self._version
        writer = Writer()

        if cipher_suite.kea == KeyExchange.ECDHE:
            assert self._group is not None
            self._key_exchange = ECDHKeyExchange(self._group)
            key_share = self._key_exchange.generate_share()
            writer.write_int(ECCurveType.NAMED_CURVE, 1)
            writer.write_int(self._group.id, 2)
            writer.write_prefixed_bytes(key_share, 1)
        elif cipher_suite.kea == KeyExchange.DHE:
            assert self._dh_parameters is not None
            self._key_exchange = FFDHKeyExchange(self._dh_parameters)
            writer.write_prefixed_bytes(int_to_bytes(self._key_exchange.p), 2)
            writer.write_prefixed_bytes(int_to_bytes(self._key_exchange.g), 2)
            writer.write_prefixed_bytes(int_to_bytes(self._key_exchange.y), 2)
        else:
            raise AlertInternalError("unsupported cipher suite selected")

        if cipher_suite.auth != Authentication.ANON:
            assert self._credential is not None

            private_key = self._credential.private_key
            ske_data = writer.tobytes()
            data = self._client_random + self._server_random + ske_data
            signature = private_key.sign(data, self._signing_signature_scheme)

            if version == TLSVersion.TLSv1_2:
                assert self._signing_signature_scheme is not None
                writer.write_int(self._signing_signature_scheme.id, 2)
            writer.write_prefixed_bytes(signature, 2)

        ske = ServerKeyExchange(writer.tobytes())
        self.message_cb(Direction.WRITE, ske)
        self._add_message(ske)

        self._set_state(ServerState.SEND_SERVER_HELLO_DONE)
        return Status.OK

    def _do_send_server_hello_done(self) -> Status:
        assert self._version is not None

        if self._certificate_requested:
            version = self._version
            cert_request: CertificateRequestTLS12 | CertificateRequest
            cert_types: list[int]
            cert_authorities: tuple[bytes, ...] = ()

            if version == TLSVersion.TLSv1_2:
                cert_types = []
                sigschemes = self._signature_schemes
                sigschemes_set = set(sigschemes)

                if not sigschemes_set.isdisjoint(RSA_SIGNATURE_SCHEMES):
                    cert_types.append(ClientCertificateType.RSA_SIGN)
                if not sigschemes_set.isdisjoint(ECDSA_SIGNATURE_SCHEMES):
                    cert_types.append(ClientCertificateType.ECDSA_SIGN)
                if not sigschemes_set.isdisjoint(EDDSA_SIGNATURE_SCHEMES):
                    cert_types.append(ClientCertificateType.ECDSA_SIGN)
                if not sigschemes_set.isdisjoint(DSA_SIGNATURE_SCHEMES):
                    cert_types.append(ClientCertificateType.DSS_SIGN)

                if not cert_types:
                    raise AlertInternalError(
                        "no supported signature algorithms"
                    )
                sigschemes_set.isdisjoint

                cert_request = CertificateRequestTLS12(
                    certificate_types=cert_types,
                    certificate_authorities=cert_authorities,
                    signature_algorithms=[s.id for s in sigschemes],
                )
            else:
                cert_types = [
                    ClientCertificateType.RSA_SIGN,
                    ClientCertificateType.DSS_SIGN,
                    ClientCertificateType.ECDSA_SIGN,
                ]
                cert_request = CertificateRequest(
                    certificate_types=cert_types,
                    certificate_authorities=cert_authorities,
                )

            self.message_cb(Direction.WRITE, cert_request)
            self._add_message(cert_request)

        server_hello_done = ServerHelloDone()
        self.message_cb(Direction.WRITE, server_hello_done)
        self._add_message(server_hello_done)

        self._set_state(ServerState.READ_CLIENT_CERTIFICATE)
        return Status.FLUSH_HANDSHAKE

    def _do_read_client_certificate(self) -> Status:
        if not self._certificate_requested:
            self._set_state(ServerState.VERIFY_CLIENT_CERTIFICATE)
            return Status.OK

        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._session is not None

        certificate = self._process_certificate(
            handshake=handshake,
            session=self._session,
            allow_anon=(self._verify_mode != VerifyMode.CERT_REQUIRED),
        )
        self.message_cb(Direction.READ, certificate)
        self._next_handshake()

        self._set_state(ServerState.VERIFY_CLIENT_CERTIFICATE)
        return Status.OK

    def _do_verify_client_certificate(self) -> Status:
        assert self._session is not None

        if self._session.peer_cert is not None:
            self._verify_x509(self._session)

        self._set_state(ServerState.READ_CLIENT_KEY_EXCHANGE)
        return Status.OK

    def _do_read_client_key_exchange(self) -> Status:
        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._version is not None
        assert self._cipher_suite is not None
        assert self._session is not None

        cke = handshake.parse_as(ClientKeyExchange)
        version = self._version
        cipher_suite = self._cipher_suite
        parser = Parser(cke.data)

        # Derive premaster secret
        if cipher_suite.kea == KeyExchange.RSA:
            assert cipher_suite.auth == Authentication.RSA
            assert self._credential is not None

            private_key = self._credential.private_key
            if not isinstance(private_key, RSAPrivateKey):
                raise AlertInternalError("not a RSA private key")

            enc_premaster_secret = parser.read_prefixed_bytes(2)
            premaster_secret = private_key.decrypt(enc_premaster_secret)
            if (
                premaster_secret is None
                or len(premaster_secret) != 48
                or bytes_to_int(premaster_secret[0:2]) != version
            ):
                premaster_secret = get_random_bytes(48)
        else:
            assert self._key_exchange is not None

            if cipher_suite.kea == KeyExchange.ECDHE:
                peer_key = parser.read_prefixed_bytes(1)
            elif cipher_suite.kea == KeyExchange.DHE:
                peer_key = parser.read_prefixed_bytes(2)
            else:
                raise AlertInternalError("unsupported cipher suite selected")

            try:
                premaster_secret = self._key_exchange.exchange(peer_key)
            except ValueError as exc:
                raise AlertIllegalParameter("invalid key share") from exc

        if parser.remaining():
            raise AlertDecodeError("trailing data in client key exchange")

        # Update hash since extended master secret required transcript
        # until client key exchange
        self.message_cb(Direction.READ, cke)
        self._next_handshake()

        if self._extended_master_secret:
            label = b"extended master secret"
            transcript = self._transcript
        else:
            label = b"master secret"
            transcript = None

        # RFC 5246 section 8.1.2
        # Remove leading zeroes from premaster secret for DHE key exchange
        if cipher_suite.kea == KeyExchange.DHE:
            premaster_secret = premaster_secret.lstrip(b"\x00")

        session = self._session
        session.extended_master_secret = self._extended_master_secret
        session.secret = self._derive_secret(
            premaster_secret, label, transcript
        )
        self._setup_key(session.secret)

        self._set_state(ServerState.READ_CLIENT_CERTIFICATE_VERIFY)
        return Status.OK

    def _do_read_client_certificate_verify(self) -> Status:
        assert self._session is not None

        if self._session.peer_cert is None:
            self._set_state(ServerState.READ_CHANGE_CIPHER_SPEC)
            return Status.OK

        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._version is not None

        cert_verify: CertificateVerifyTLS12 | CertificateVerify
        if self._version >= TLSVersion.TLSv1_2:
            cert_verify = handshake.parse_as(CertificateVerifyTLS12)
        else:
            cert_verify = handshake.parse_as(CertificateVerify)

        self._process_certificate_verify(
            session=self._session,
            cert_verify=cert_verify,
            supported_sigschemes=self._signature_schemes,
        )
        self.message_cb(Direction.READ, cert_verify)
        self._next_handshake()

        self._set_state(ServerState.READ_CHANGE_CIPHER_SPEC)
        return Status.OK

    def _do_read_change_cipher_spec(self) -> Status:
        self._set_state(ServerState.PROCESS_CHANGE_CIPHER_SPEC)
        return Status.READ_CHANGE_CIPHER_SPEC

    def _do_process_change_cipher_spec(self) -> Status:
        self._setup_traffic(Direction.READ)
        self._set_state(ServerState.READ_NEXT_PROTO)
        return Status.OK

    def _do_read_next_proto(self) -> Status:
        if not self._npn_expected:
            self._set_state(ServerState.READ_CLIENT_FINISHED)
            return Status.OK

        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        next_proto = handshake.parse_as(NextProtocol)

        if next_proto.next_protocol not in self._npn_protocols:
            raise AlertIllegalParameter("peer selected unexpected next_proto")

        self._npn_protocol = next_proto.next_protocol

        self.message_cb(Direction.READ, next_proto)
        self._next_handshake()

        self._set_state(ServerState.READ_CLIENT_FINISHED)
        return Status.OK

    def _do_read_client_finished(self) -> Status:
        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._session is not None

        finished = handshake.parse_as(Finished)
        master_secret = self._session.secret
        expected_verify_data = self._derive_finished_verify_data(
            master_secret, b"client finished"
        )
        if not compare_digest(finished.verify_data, expected_verify_data):
            raise AlertDecryptError("finished verify data mismatch")

        self.message_cb(Direction.READ, finished)
        self._next_handshake()

        if self._session_reused:
            self._set_state(ServerState.FINISHED_SERVER_HANDSHAKE)
        else:
            self._set_state(ServerState.SEND_SESSION_TICKET)
        return Status.OK

    def _do_send_session_ticket(self) -> Status:
        if self._ticket_expected:
            assert self._session is not None

            session = self._session
            session.rebase_time()
            ticket = self._encrypt_session(session)

            if ticket:
                ticket_lifetime = int(session.timeout.total_seconds())
                new_session_ticket = NewSessionTicket(ticket_lifetime, ticket)
                self.message_cb(Direction.WRITE, new_session_ticket)
                self._add_message(new_session_ticket)

        self._set_state(ServerState.SEND_CHANGE_CIPHER_SPEC)
        return Status.PACK_FLIGHT

    def _do_send_change_cipher_spec(self) -> Status:
        self._set_state(ServerState.SEND_SERVER_FINISHED)
        return Status.WRITE_CHANGE_CIPHER_SPEC

    def _do_send_server_finished(self) -> Status:
        assert self._session is not None

        self._setup_traffic(Direction.WRITE)

        master_secret = self._session.secret
        verify_data = self._derive_finished_verify_data(
            master_secret, b"server finished"
        )
        finished = Finished(verify_data)
        self.message_cb(Direction.WRITE, finished)
        self._add_message(finished)

        if self._session_reused:
            self._set_state(ServerState.READ_CHANGE_CIPHER_SPEC)
        else:
            self._set_state(ServerState.FINISHED_SERVER_HANDSHAKE)
        return Status.FLUSH_HANDSHAKE

    def _do_select_parameters_tls13(self) -> Status:
        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._version is not None
        assert self._peer_cipher_suites is not None

        if self.has_unprocessed_data():
            raise AlertUnexpectedMessage("trailing handshake data")

        version = self._version
        supported_cipher_suites = self._cipher_suites
        peer_cipher_suites = self._peer_cipher_suites

        for cipher_suite in supported_cipher_suites:
            if (
                cipher_suite.minimum_version
                <= version
                <= cipher_suite.maximum_version
                and cipher_suite.id in peer_cipher_suites
            ):
                self._cipher_suite = cipher_suite
                break
        else:
            raise AlertHandshakeFailure("no supported cipher suite")

        client_hello = handshake.parse_as(ClientHello)

        # Update session id
        self._session_id = client_hello.session_id

        # Process extenions
        extensions = client_hello.extensions
        self._process_extensions(extensions)

        session = None
        key_schedule = None
        psk_kex_mode = None

        psk_ext = extensions.get(PSKClientExtension)
        if psk_ext is not None:
            psk_kex_modes_ext = extensions.get(PSKKeyExchangeModesExtension)

            # RFC 8446, section 4.2.9
            # servers MUST abort the handshake if the client send
            # pre_shared_key without psk_key_exchange_modes.
            if psk_kex_modes_ext is None:
                raise AlertMissingExtension(
                    "missing PSK key exchange modes extension"
                )

            psk_kex_mode = negotiate(
                self._psk_kex_modes, psk_kex_modes_ext.data
            )
            if psk_kex_mode is not None:
                binders = psk_ext.binders
                transcript = self._transcript.copy()
                transcript.update_hash(
                    self._get_client_hello_without_binders(handshake, psk_ext)
                )

                for index, psk_identity in enumerate(psk_ext.identities):
                    session = self._decrypt_session(psk_identity.identity)
                    if session is None:
                        continue

                    key_schedule = KeySchedule(cipher_suite.prf_hash)
                    key_schedule.extract(session.secret)
                    binder_key = key_schedule.derive_secret(
                        b"res binder", self._transcript
                    )
                    expected_binder = key_schedule.finished_verify_data(
                        binder_key, transcript
                    )
                    if not compare_digest(binders[index], expected_binder):
                        raise AlertDecryptError("binder mismatch")

                    self._session_reused = True
                    self._psk_index = index
                    # Store in case of HRR
                    self._pre_shared_key = (psk_identity, binder_key)
                    break

        if self._session_reused:
            assert session is not None
            assert key_schedule is not None
            new_session = session.copy()
            new_session.renew_timeout()
        else:
            if self._credential is None:
                raise AlertHandshakeFailure("credential not provided")
            if self._peer_signature_schemes is None:
                raise AlertMissingExtension(
                    "missing signature algorithms extension"
                )

            x509_cert = self._credential.certificate
            try:
                public_key = load_certificate_public_key(x509_cert)
            except (ValueError, TypeError) as exc:
                raise AlertInternalError(str(exc)) from None

            supported_sigalgs = self._filter_sigschemes(
                version=version,
                public_key=public_key,
                public_key_oid=x509_cert.public_key_algorithm_oid,
                supported_sigschemes=self._signing_signature_schemes,
            )
            self._signing_signature_scheme = negotiate(
                supported_sigalgs,
                self._peer_signature_schemes,
                AlertHandshakeFailure("no supported signature algorithm"),
            )

            new_session = self._get_new_session()
            key_schedule = KeySchedule(cipher_suite.prf_hash)
            key_schedule.extract(None)

        if (
            not self._session_reused
            or psk_kex_mode == PSKKeyExchangeMode.PSK_DHE_KE
        ):
            if self._peer_supported_groups is None:
                raise AlertMissingExtension(
                    "missing supported groups extension"
                )

            key_share_ext = extensions.get(KeyShareClientExtension)
            if key_share_ext is None:
                raise AlertMissingExtension("missing key share extension")

            shared_key_shares = {
                key_share.group: key_share.key_exchange
                for key_share in key_share_ext.key_shares
            }
            if len(shared_key_shares) != len(key_share_ext.key_shares):
                raise AlertIllegalParameter("received duplicated groups")

            for group_id in shared_key_shares:
                if group_id not in self._peer_supported_groups:
                    raise AlertIllegalParameter("received invalid group")

            # Check if prefered key share in client key share. If not,
            # check if it is in client supported groups. If so, do a
            # Hello Retry Request else select key share from ecc curves
            # and dh groups
            """
            cipher_suite.minimum_version
            <= version
            <= cipher_suite.maximum_version
            and cipher_suite.id in peer_cipher_suites
            """
            for group in self._supported_groups:
                if (
                    version < group.minimum_version
                    or version > group.maximum_version
                ):
                    continue
                if group.id in shared_key_shares:
                    self._group = group
                    self._peer_key = shared_key_shares[group.id]
                    break
                if group in self._peer_supported_groups:
                    self._group_hrr = group
                    break
            else:
                raise AlertHandshakeFailure("no supported key shares group")

        new_session.cipher_suite = self._cipher_suite
        new_session.early_alpn = self._alpn_protocol

        alps_ext = extensions.get(ALPSClientExtension)
        if (
            alps_ext is not None
            and self._alpn_protocol is not None
            and self._alpn_protocol in self._alps
            and self._alpn_protocol in alps_ext.protocols
        ):
            new_session.has_alps = True
            new_session.local_alps = self._alps[self._alpn_protocol]

        self._session = new_session
        self._key_schedule = key_schedule

        # Early data key required update client hello hash
        self.message_cb(Direction.READ, client_hello)
        self._next_handshake()

        if self._cookie is not None or self._group_hrr is not None:
            hrr = True
        else:
            hrr = False

        if self._early_data_offered:
            if psk_ext is None:
                raise AlertIllegalParameter(
                    "received unexpected early data extension"
                )

            if self._session_reused:
                assert session is not None
                new_session.ticket_max_early_data = (
                    session.ticket_max_early_data
                )

            if (
                self._enable_early_data
                # RFC8446 Section 4.2.10
                # early data MUST be the first PSK listed in the client's
                # "pre_shared_key" extension
                and self._psk_index == 0
                and not hrr
                and session is not None
                and session.ticket_max_early_data > 0
                and (self._alpn_protocol == session.early_alpn)
                and (
                    session.has_alps == new_session.has_alps
                    and session.local_alps == new_session.local_alps
                )
            ):
                self._early_data_status = EarlyDataStatus.ACCEPTED

                if new_session.has_alps:
                    new_session.peer_alps = session.peer_alps

                # Install the 0-RTT decryption key
                self._setup_secret_tls13(
                    direction=Direction.READ,
                    epoch=Epoch.ZERO_RTT,
                    label=b"c e traffic",
                    transcript=self._transcript,
                )
            else:
                self._early_data_status = EarlyDataStatus.REJECTED
                self._skip_early_data = True

        if hrr:
            self._transcript.update_for_hrr(cipher_suite.prf_hash)
            self._set_state(ServerState.SEND_HELLO_RETRY_REQUEST_TLS13)
            return Status.OK

        self._set_state(ServerState.SEND_SERVER_HELLO_TLS13)
        return Status.OK

    def _do_send_hello_retry_request_tls13(self) -> Status:
        assert self._version is not None
        assert self._server_version is not None
        assert self._cipher_suite is not None

        extensions = Extensions()

        # Supported versions
        version = self._version
        extensions.append(SupportedVersionsServerExtension(version))

        # Cookie
        if self._cookie is not None:
            extensions.append(CookieExtension(self._cookie))

        # Key share group
        if self._group_hrr is not None:
            extensions.append(KeyShareHRRExtension(self._group_hrr.id))

        if not extensions:
            raise AlertInternalError(
                "no extensions to send in hello retry request"
            )

        hrr = ServerHello(
            version=self._server_version,
            random=TLS13_HRR_SENTINEL,
            session_id=self._session_id,
            cipher_suite=self._cipher_suite.id,
            compression_method=Compression.NULL,
            extensions=extensions,
        )
        if self._ech_status == ECHStatus.ACCEPTED:
            self._apply_ech_acceptance(hrr, is_hrr=True)

        self.message_cb(Direction.WRITE, hrr)
        self._add_message(hrr)

        self._hello_retry_request_used = True

        self._set_state(ServerState.HRR_COMPAT_CSS_TLS13)
        return Status.FLUSH_HANDSHAKE

    def _do_hrr_compat_ccs_tls13(self) -> Status:
        self._set_state(ServerState.READ_SECOND_CLIENT_HELLO_TLS13)
        if self.configuration.middlebox_compat:
            return Status.WRITE_CHANGE_CIPHER_SPEC
        return Status.OK

    def _do_read_second_client_hello_tls13(self) -> Status:
        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._version is not None
        assert self._server_version is not None
        assert self._cipher_suite is not None
        assert self._key_schedule is not None

        client_hello = handshake.parse_as(ClientHello)

        if self.has_unprocessed_data():
            raise AlertUnexpectedMessage("trailing handshake data")

        if self._ech_status == ECHStatus.ACCEPTED:
            assert self._ech_context is not None

            context = self._ech_context
            ech_ext = client_hello.extensions.get(ECHClientExtension)
            if ech_ext is None:
                raise AlertMissingExtension(
                    "missing ECH extension in second client hello"
                )
            if ech_ext.ech_client_hello_type != ECHClientHelloType.OUTER:
                raise AlertIllegalParameter(
                    "received invalid ECH client hello type in second client "
                    "hello after ECH acceptance"
                )
            if ech_ext.config_id != context.config_id:
                raise AlertIllegalParameter(
                    "received config_id changed in ECH extension in second "
                    "client hello after ECH acceptance"
                )
            if ech_ext.hpke_aead_id != context.aead_id:
                raise AlertIllegalParameter(
                    "received hpke_aead_id changed in ECH extension in second "
                    "client hello after ECH acceptance"
                )
            if ech_ext.hpke_kdf_id != context.kdf_id:
                raise AlertIllegalParameter(
                    "received hpke_kdf_id changed in ECH extension in second "
                    "client hello after ECH acceptance"
                )
            if len(ech_ext.enc) > 0:
                raise AlertIllegalParameter(
                    "received non-empty enc in ECH extension in second client "
                    "hello after ECH acceptance"
                )

            payload = ech_ext.payload
            aad = self._get_ech_aad(client_hello, ech_ext)
            inner_client_hello = self._decrypt_ech_payload(
                self._ech_context, client_hello, payload, aad
            )
            self.message_cb(Direction.READ, client_hello)
            handshake.set_message(inner_client_hello)
            client_hello = inner_client_hello

        # Process extensions
        extensions = client_hello.extensions

        supported_vers_ext = extensions.get(SupportedVersionsClientExtension)
        if (
            client_hello.version != self._server_version
            or supported_vers_ext is None
            or self._version not in supported_vers_ext.data
        ):
            raise AlertProtocolVersion("received inconsistent client hello")

        if (
            client_hello.random != self._client_random
            or client_hello.session_id != self._session_id
            or Compression.NULL not in client_hello.compression_methods
            or self._cipher_suite not in client_hello.cipher_suites
        ):
            raise AlertIllegalParameter("received inconsistent client hello")

        if self._group_hrr is None and self._cookie is None:
            raise AlertInternalError(
                "no supported key share or cookie extension"
            )

        if self._group_hrr is not None:
            key_share_ext = extensions.get(KeyShareClientExtension)
            if key_share_ext is None:
                raise AlertMissingExtension("missing key share extension")
            if len(key_share_ext.key_shares) != 1:
                raise AlertIllegalParameter(
                    "received inconsistent client hello"
                )

            key_share_entry = key_share_ext.key_shares[0]
            if key_share_entry.group != self._group_hrr:
                raise AlertIllegalParameter("received invalid key share group")

            self._group = self._group_hrr
            self._peer_key = key_share_entry.key_exchange

        if self._cookie is not None:
            cookie_ext = extensions.get(CookieExtension)
            if cookie_ext is None:
                raise AlertMissingExtension("missing cookie extension")
            if cookie_ext.data != self._cookie:
                raise AlertIllegalParameter(
                    "received malformed cookie extension"
                )

        if self._psk_index is not None:
            assert self._pre_shared_key is not None

            psk_ext = extensions.get(PSKClientExtension)
            if psk_ext is None:
                raise AlertMissingExtension("missing PSK extension")

            exp_identity = self._pre_shared_key[0].identity
            binder_key = self._pre_shared_key[1]

            binders = psk_ext.binders
            transcript = self._transcript.copy()
            transcript.update_hash(
                self._get_client_hello_without_binders(handshake, psk_ext)
            )

            for idx, psk_identity in enumerate(psk_ext.identities):
                if psk_identity.identity != exp_identity:
                    continue

                expected_binder = self._key_schedule.finished_verify_data(
                    binder_key, transcript
                )
                if not compare_digest(binders[idx], expected_binder):
                    raise AlertDecryptError("binder mismatch")

                self._psk_index = idx
                break
            else:
                raise AlertDecryptError("missing expected psk identity")

        self._next_handshake()
        self.message_cb(Direction.READ, client_hello)

        self._set_state(ServerState.SEND_SERVER_HELLO_TLS13)
        return Status.OK

    def _do_send_server_hello_tls13(self) -> Status:
        assert self._version is not None
        assert self._server_version is not None
        assert self._cipher_suite is not None
        assert self._key_schedule is not None
        assert self._session is not None
        assert self._key_schedule.generation == 1

        extensions = Extensions()

        version = self._version
        extensions.append(SupportedVersionsServerExtension(version))

        if self._psk_index is not None:
            extensions.append(PSKServerExtension(self._psk_index))

        if self._group is not None:
            assert self._peer_key is not None
            key = self._peer_key
            kex = get_key_exchange(self._group)
            assert kex is not None

            try:
                key_share, shared_secret = kex.generate_and_exchange(key)
            except ValueError as exc:
                raise AlertIllegalParameter(
                    "failed to generate key share and exchange key"
                ) from exc

            key_share_entry = KeyShareEntry(self._group.id, key_share)
            extensions.append(KeyShareServerExtension(key_share_entry))
        else:
            shared_secret = None

        server_hello = ServerHello(
            version=self._server_version,
            random=self._server_random,
            session_id=self._session_id,
            cipher_suite=self._cipher_suite.id,
            compression_method=Compression.NULL,
            extensions=extensions,
        )
        if self._ech_status == ECHStatus.ACCEPTED:
            self._apply_ech_acceptance(server_hello, is_hrr=False)

        self.message_cb(Direction.WRITE, server_hello)
        self._add_message(server_hello)

        self._key_schedule.extract(shared_secret)
        self._setup_secret_tls13(
            direction=Direction.WRITE,
            epoch=Epoch.HANDSHAKE,
            label=b"s hs traffic",
            transcript=self._transcript,
        )
        self._setup_secret_tls13(
            direction=Direction.READ,
            epoch=Epoch.HANDSHAKE,
            label=b"c hs traffic",
            transcript=self._transcript,
        )

        self._set_state(ServerState.SERVER_HELLO_COMPAT_CSS_TLS13)
        return Status.PACK_FLIGHT

    def _do_server_hello_compat_ccs_tls13(self) -> Status:
        self._set_state(ServerState.SEND_ENCRYPTED_EXTENSIONS_TLS13)
        if (
            self.configuration.middlebox_compat
            and not self._hello_retry_request_used
        ):
            return Status.WRITE_CHANGE_CIPHER_SPEC
        return Status.OK

    def _do_send_encrypted_extensions_tls13(self) -> Status:
        assert self._key_schedule is not None
        assert self._session is not None

        self._setup_traffic_tls13(Direction.WRITE, Epoch.HANDSHAKE)

        encrypted_extensions = EncryptedExtensions(self._get_extensions())
        self.message_cb(Direction.WRITE, encrypted_extensions)
        self._add_message(encrypted_extensions)

        if self._session_reused:
            self._set_state(ServerState.SEND_SERVER_FINISHED_TLS13)
            return Status.OK

        if self._verify_mode != VerifyMode.CERT_NONE:
            context = b""
            extensions = Extensions()

            # Signature Algorithms
            sigalgs = [s.id for s in self._signature_schemes]
            extensions.append(SignatureAlgorithmsExtension(sigalgs))

            # Certificate compression algorithm
            if self._certificate_compressions:
                extensions.append(
                    CompressedCertificateExtension(
                        self._certificate_compressions
                    )
                )

            cert_request = CertificateRequestTLS13(context, extensions)
            self.message_cb(Direction.WRITE, cert_request)
            self._add_message(cert_request)

            self._certificate_requested = True

        assert self._credential is not None
        assert self._signing_signature_scheme is not None

        certificate = self._create_certificate_tls13(
            credential=self._credential,
            compression=self._certificate_compression,
        )
        self.message_cb(Direction.WRITE, certificate)
        self._add_message(certificate)

        private_key = self._credential.private_key
        data = self._key_schedule.certificate_verify_data(
            TLS13_SERVER_CONTEXT_STRING, self._transcript
        )
        signature = private_key.sign(data, self._signing_signature_scheme)

        cert_verify = CertificateVerifyTLS12(
            signature, self._signing_signature_scheme.id
        )
        self.message_cb(Direction.WRITE, cert_verify)
        self._add_message(cert_verify)

        self._set_state(ServerState.SEND_SERVER_FINISHED_TLS13)
        return Status.OK

    def _do_send_server_finished_tls13(self) -> Status:
        assert self._session is not None
        assert self._key_schedule is not None
        assert self._key_schedule.generation == 2

        verify_data = self._key_schedule.finished_verify_data(
            self._enc_secret[Epoch.HANDSHAKE], self._transcript
        )
        finished = Finished(verify_data)
        self.message_cb(Direction.WRITE, finished)
        self._add_message(finished)

        self._key_schedule.extract(None)
        self._setup_secret_tls13(
            direction=Direction.WRITE,
            epoch=Epoch.APPLICATION_DATA,
            label=b"s ap traffic",
            transcript=self._transcript,
        )
        self._setup_secret_tls13(
            direction=Direction.READ,
            epoch=Epoch.APPLICATION_DATA,
            label=b"c ap traffic",
            transcript=self._transcript,
        )

        self._set_state(ServerState.READ_SECOND_CLIENT_FLIGHT_TLS13)
        return Status.FLUSH_HANDSHAKE

    def _do_read_second_client_flight_tls13(self) -> Status:
        self._setup_traffic_tls13(Direction.WRITE, Epoch.APPLICATION_DATA)

        if self._early_data_status == EarlyDataStatus.ACCEPTED:
            self._setup_traffic_tls13(Direction.READ, Epoch.ZERO_RTT)
            self._can_early_write = True
            self._can_early_read = True
            self._in_early_data = True

            self._set_state(ServerState.PROCESS_END_OF_EARLY_DATA_TLS13)
            return Status.READ_END_OF_EARLY_DATA

        self._set_state(ServerState.PROCESS_END_OF_EARLY_DATA_TLS13)
        return Status.OK

    def _do_process_end_of_early_data_tls13(self) -> Status:
        if self._early_data_status == EarlyDataStatus.ACCEPTED:
            handshake = self._read_handshake()
            if handshake is None:
                return Status.READ_HANDSHAKE

            end_of_early_data = handshake.parse_as(EndOfEarlyData)
            self._close_early_data()

            self.message_cb(Direction.READ, end_of_early_data)
            self._next_handshake()

        self._setup_traffic_tls13(Direction.READ, Epoch.HANDSHAKE)

        self._set_state(ServerState.READ_CLIENT_ENCRYPTED_EXTENSIONS_TLS13)
        return Status.OK

    def _do_read_client_encrypted_extensions_tls13(self) -> Status:
        assert self._session is not None

        if not (
            self._session.has_alps
            and self._early_data_status != EarlyDataStatus.ACCEPTED
        ):
            self._set_state(ServerState.READ_CLIENT_CERTIFICATE_TLS13)
            return Status.OK

        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        encrypted_extensiosn = handshake.parse_as(EncryptedExtensions)

        # Process extensions
        extensions = encrypted_extensiosn.extensions
        allowed_extensions = set((ExtensionType.APPLICATION_SETTINGS,))

        # ALPS extension
        alps_ext = extensions.get(ALPSExtension)
        if alps_ext is None:
            raise AlertMissingExtension("missing ALPS extension")

        self._session.peer_alps = alps_ext.settings

        if not extensions.has_allowed(allowed_extensions):
            raise AlertUnsupportedExtension("received unexpected extensions")

        self.message_cb(Direction.READ, encrypted_extensiosn)
        self._next_handshake()

        self._set_state(ServerState.READ_CLIENT_CERTIFICATE_TLS13)
        return Status.OK

    def _do_read_client_certificate_tls13(self) -> Status:
        if not self._certificate_requested:
            self._set_state(ServerState.READ_CLIENT_FINISHED_TLS13)
            return Status.OK

        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._session is not None

        certificate = self._process_certificate_tls13(
            handshake=handshake,
            session=self._session,
            allow_anon=(self._verify_mode != VerifyMode.CERT_REQUIRED),
            allow_compression=True,
        )
        if (
            self._session.peer_cert is not None
            and self._verify_mode != VerifyMode.CERT_NONE
        ):
            self._verify_x509(self._session)

        self.message_cb(Direction.READ, certificate)
        self._next_handshake()

        self._set_state(ServerState.READ_CLIENT_CERTIFICATE_VERIFY_TLS13)
        return Status.OK

    def _do_read_client_certificate_verify_tls13(self) -> Status:
        assert self._session is not None

        if self._session.peer_cert is None:
            self._set_state(ServerState.READ_CLIENT_FINISHED_TLS13)
            return Status.OK

        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        cert_verify = handshake.parse_as(CertificateVerifyTLS12)
        self._process_certificate_verify(
            session=self._session,
            cert_verify=cert_verify,
            supported_sigschemes=self._signature_schemes,
        )
        self.message_cb(Direction.READ, cert_verify)
        self._next_handshake()

        self._set_state(ServerState.READ_CLIENT_FINISHED_TLS13)
        return Status.OK

    def _do_read_client_finished_tls13(self) -> Status:
        handshake = self._read_handshake()
        if handshake is None:
            return Status.READ_HANDSHAKE

        assert self._key_schedule is not None

        finished = handshake.parse_as(Finished)
        expected_verify_data = self._key_schedule.finished_verify_data(
            self._dec_secret[Epoch.HANDSHAKE], self._transcript
        )
        if not compare_digest(finished.verify_data, expected_verify_data):
            raise AlertDecryptError("finished verify data mismatch")

        self.message_cb(Direction.READ, finished)
        self._next_handshake()

        self._setup_traffic_tls13(Direction.READ, Epoch.APPLICATION_DATA)

        self._set_state(ServerState.SEND_NEWSESSION_TICKET_TLS13)
        return Status.OK

    def _do_send_new_session_ticket_tls13(self) -> Status:
        if self.configuration.ticket_aead is None:
            self._set_state(ServerState.FINISHED_SERVER_HANDSHAKE)
            return Status.OK

        assert self._key_schedule is not None
        assert self._session is not None
        assert self._key_schedule.generation == 3

        # Resumption master secret
        master_secret = self._key_schedule.derive_secret(
            b"res master", self._transcript
        )
        session = self._session
        session.rebase_time()

        extensions = Extensions()

        if self._enable_early_data and self._ticket_max_early_data > 0:
            extensions.append(EarlyDataExtension(self._ticket_max_early_data))
            session.ticket_max_early_data = self._ticket_max_early_data

        for i in range(2):
            ticket_nonce = int_to_bytes(i, 1)

            new_session = session.copy(include_noauth=True)
            new_session.ticket = get_random_bytes(64)
            new_session.ticket_age_add = bytes_to_int(get_random_bytes(4))
            new_session.not_resumable = False
            new_session.secret = self._key_schedule.resumption_secret(
                master_secret, ticket_nonce
            )

            # Ticket
            ticket = self._encrypt_session(new_session)
            if ticket:
                new_session_ticket = NewSessionTicketTLS13(
                    ticket_lifetime=int(new_session.timeout.total_seconds()),
                    ticket_age_add=new_session.ticket_age_add,
                    ticket_nonce=ticket_nonce,
                    ticket=ticket,
                    extensions=extensions,
                )
                self.message_cb(Direction.WRITE, new_session_ticket)
                self._add_message(new_session_ticket, update_hash=False)

        self._set_state(ServerState.FINISHED_SERVER_HANDSHAKE)
        return Status.PACK_FLIGHT

    def _do_finish_server_handshake(self) -> Status:
        assert self._session is not None

        if not self._session_reused:
            self._session.not_resumable = False

        self._session_established = True

        self._set_state(ServerState.DONE)
        return Status.OK

    def _do_read_post_handshake(self) -> Status:
        handshake = self._read_handshake()
        if handshake is None:
            self._set_state(ServerState.DONE)
            return Status.OK

        assert self._version is not None

        if self._version >= TLSVersion.TLSv1_3:
            return self._post_handshake_tls13(handshake)
        else:
            return self._post_handshake(handshake)

    def _do_process_update_traffic(self) -> Status:
        self._set_state(ServerState.COMPLETE_UPDATE_TRAFFIC)
        return Status.PACK_FLIGHT

    def _do_complete_update_traffic(self) -> Status:
        self._setup_upd_secret_tls13(Direction.WRITE)
        self._set_state(ServerState.DONE)
        return Status.OK

    def _post_handshake(self, handshake: Handshake) -> Status:
        raise AlertUnexpectedMessage(
            "received unexpected post handshake message"
        )

    def _post_handshake_tls13(self, handshake: Handshake) -> Status:
        if handshake.handshake_type == HandshakeType.KEY_UPDATE:
            key_update = handshake.parse_as(KeyUpdate)
            message_type = key_update.message_type

            if message_type not in (
                KeyUpdateMessageType.UPDATE_NOT_REQUESTED,
                KeyUpdateMessageType.UPDATE_REQUESTED,
            ):
                raise AlertIllegalParameter(
                    "received invalid key update message type"
                )

            self.message_cb(Direction.READ, key_update)
            self._next_handshake(update_hash=False)

            self._setup_upd_secret_tls13(Direction.READ)

            if message_type == KeyUpdateMessageType.UPDATE_REQUESTED:
                self._write_key_update(
                    KeyUpdateMessageType.UPDATE_NOT_REQUESTED
                )

                self._set_state(ServerState.COMPLETE_UPDATE_TRAFFIC)
                return Status.PACK_FLIGHT

            return Status.OK

        raise AlertUnexpectedMessage(
            "received unexpected post handshake message"
        )

    def _get_client_hello_without_binders(
        self,
        handshake: Handshake,
        psk_ext: PSKClientExtension,
    ) -> bytes:
        assert handshake.handshake_type == HandshakeType.CLIENT_HELLO

        handshake_data = self._pack_handshake(handshake)
        binders = psk_ext.binders
        total_binders_length = sum(1 + len(binder) for binder in binders)
        total_length = 2 + total_binders_length
        return handshake_data[:-total_length]

    def _get_extensions(self) -> Extensions:
        assert self._version is not None
        assert self._session is not None

        extensions = Extensions()

        # Server Name Indicator
        # RFC 6066
        # When resuming a session, the server MUST NOT include a server_name
        # extension in the server hello.
        if self._ack_server_name and not self._session_reused:
            extensions.append(SNIServerExtension())

        # ALPN Protocols
        if self._alpn_protocol is not None:
            assert not self._npn_expected
            extensions.append(ALPNServerExtension(self._alpn_protocol))

        if self._version >= TLSVersion.TLSv1_3:
            # Early Data
            if self._early_data_status == EarlyDataStatus.ACCEPTED:
                extensions.append(EarlyDataServerExtension())

            # ECH retry configs
            if self._ech_status == ECHStatus.REJECTED:
                retry_configs = [
                    k.ech_config for k in self._ech_keys if k.is_retry_config
                ]
                if retry_configs:
                    extensions.append(ECHServerExtension(retry_configs))

            # ALPS
            if (
                self._session.has_alps
                and self._early_data_status != EarlyDataStatus.ACCEPTED
            ):
                extensions.append(ALPSExtension(self._session.local_alps))
        else:
            # Renegotiation Info
            if self._secure_renegotiation:
                extensions.append(RenegotiationInfoExtension(b""))

            # Extended Master Secret
            if self._extended_master_secret:
                extensions.append(ExtendedMasterSecretExtension())

            # Encrypt then Mac
            if self._encrypt_then_mac:
                extensions.append(EncryptThenMacExtension())

            # EC Point Formats
            if ExtensionType.EC_POINT_FORMATS in self._extensions_recv:
                extensions.append(
                    ECPointFormatsExtension(self._ec_point_formats)
                )

            # NPN Protocols
            if self._npn_expected:
                extensions.append(NPNServerExtension(self._npn_protocols))

            # Session Ticket
            if self._ticket_expected:
                extensions.append(SessionTicketExtension(b""))

        return extensions

    def _process_extensions(self, extensions: Extensions) -> None:
        assert self._version is not None
        assert self._cipher_suite is not None
        assert self._peer_cipher_suites is not None

        version = self._version
        cipher_suite = self._cipher_suite
        self._extensions_recv = set(extensions.get_types())

        if version >= TLSVersion.TLSv1_3:
            # Certificate compressions extension
            comp_cert_ext = extensions.get(CompressedCertificateExtension)
            if (
                self._certificate_compressions is not None
                and comp_cert_ext is not None
            ):
                self._certificate_compression = negotiate(
                    self._certificate_compressions, comp_cert_ext.data
                )

            # Post handshake authentication extension
            pha_ext = extensions.get(PostHandshakeAuthExtension)
            if self._enable_pha and pha_ext is not None:
                self._post_handshake_auth = True

            # Early data extension
            early_data_ext = extensions.get(EarlyDataServerExtension)
            if early_data_ext is not None:
                self._early_data_offered = True
        else:
            # Renegotiation info extension
            ri_ext = extensions.get(RenegotiationInfoExtension)
            if ri_ext is not None:
                if ri_ext.data:
                    raise AlertHandshakeFailure(
                        "received invalid renegotiation info extension"
                    )
                self._secure_renegotiation = True
            elif (
                CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV
                in self._peer_cipher_suites
            ):
                self._secure_renegotiation = True

            # Extended master secret extension
            ems_ext = extensions.get(ExtendedMasterSecretExtension)
            if self._enable_ems is not None:
                if ems_ext is not None:
                    self._extended_master_secret = True

            # Encrypt-then-mac extension
            etm_ext = extensions.get(EncryptThenMacExtension)
            is_block_cipher = cipher_suite.symmetric in (
                Symmetric.AES_128_CBC,
                Symmetric.AES_256_CBC,
                Symmetric.TRIPLE_DES_EDE_CBC,
            )
            if self._enable_etm and is_block_cipher and etm_ext is not None:
                self._encrypt_then_mac = True

            # EC point formats extension
            ecpfs_ext = extensions.get(ECPointFormatsExtension)
            if (
                ecpfs_ext is not None
                and ECPointFormat.UNCOMPRESSED not in ecpfs_ext.data
            ):
                raise AlertIllegalParameter(
                    "received invalid EC point formats extension"
                )

            # NPN extension
            npn_ext = extensions.get(NPNClientExtension)
            if (
                npn_ext is not None
                and self._alpn_protocol is None
                and self._npn_protocols
            ):
                self._npn_expected = True

    def _decrypt_session(self, ticket: bytes) -> TLSSession | None:
        ticket_aead = self.configuration.ticket_aead
        if ticket_aead is None or not ticket:
            return None

        assert self.protocol_version is not None
        assert self._version is not None
        assert self._cipher_suite is not None

        ticket_context = TicketContext(
            server_name=self._server_name,
            cipher_suite=self._cipher_suite,
            protocol_version=self.protocol_version,
        )
        session_data = ticket_aead.open(ticket, ticket_context)
        if session_data is not None:
            session_data = bytes(session_data)
            try:
                session = TLSSession.from_bytes(session_data)
            except Exception:
                pass
        else:
            session = None

        if (
            session is not None
            and session.time_valid()
            and session.is_server
            and session.version == self._version
            and session.cipher_suite == self._cipher_suite
            and not session.not_resumable
        ):
            return session
        return None

    def _encrypt_session(self, session: TLSSession) -> bytes | None:
        ticket_aead = self.configuration.ticket_aead
        if ticket_aead is None:
            return None

        assert self.protocol_version is not None
        assert self._cipher_suite is not None

        session_data = session.to_bytes()
        ticket_context = TicketContext(
            server_name=self._server_name,
            cipher_suite=self._cipher_suite,
            protocol_version=self.protocol_version,
        )
        ticket = ticket_aead.seal(session_data, ticket_context)
        if ticket is not None:
            return bytes(ticket)
        return None

    def _decrypt_ech(self, client_hello: ClientHello) -> ClientHello | None:
        ech_ext = client_hello.extensions.get(ECHClientExtension)
        if ech_ext is None:
            return None
        if ech_ext.ech_client_hello_type != ECHClientHelloType.OUTER:
            return None

        config_id = ech_ext.config_id
        kdf_id = ech_ext.hpke_kdf_id
        aead_id = ech_ext.hpke_aead_id
        cipher_suite = (kdf_id, aead_id)
        payload = ech_ext.payload
        aad = None

        for ech_key in self._ech_keys:
            ech_config = ech_key.ech_config
            if (
                config_id != ech_config.config_id
                or cipher_suite not in ech_config.cipher_suites
            ):
                continue

            info = b"tls ech" + b"\x00" + ech_config.to_bytes()
            try:
                kem = hpke.KEM.from_id(ech_config.kem_id)
                kdf = hpke.KDF.from_id(kdf_id)
                aead = hpke.AEAD.from_id(aead_id)
                suite = hpke.Suite(kem, kdf, aead)
                ctx = suite.setup_recv(ech_ext.enc, ech_key.private_key, info)
            except ValueError:
                continue

            context = ECHContext(
                kdf_id=kdf_id,
                aead_id=aead_id,
                kem_id=ech_config.kem_id,
                config_id=config_id,
                public_name=ech_config.public_name,
                maximum_name_length=ech_config.maximum_name_length,
                extensions=ech_config.extensions,
                enc=ech_ext.enc,
                hpke_context=ctx,
            )

            if aad is None:
                aad = self._get_ech_aad(client_hello, ech_ext)

            try:
                inner_client_hello = self._decrypt_ech_payload(
                    context, client_hello, payload, aad
                )
            except AlertDecryptError:
                continue

            self._ech_status = ECHStatus.ACCEPTED
            self._ech_context = context
            return inner_client_hello

        self._ech_status = ECHStatus.REJECTED
        return None

    def _decrypt_ech_payload(
        self,
        context: ECHContext,
        outer_hello: ClientHello,
        payload: bytes,
        aad: bytes,
    ) -> ClientHello:
        hpke_context = cast(hpke.ReceiverContext, context.hpke_context)
        try:
            data = hpke_context.open(payload, aad)
        except hpke.InvalidTag:
            raise AlertDecryptError("failed to decode ECH")

        inner_hello, trailling = ClientHello.from_bytes_with_trailing(data)

        if trailling.count(0) != len(trailling):
            raise AlertIllegalParameter(
                "received encoded inner hello padding not all zero"
            )
        if len(inner_hello.session_id) > 0:
            raise AlertIllegalParameter(
                "received non-empty session_id in encoded inner hello"
            )
        if not inner_hello.extensions:
            raise AlertIllegalParameter(
                "missing extensions in encoded inner hello"
            )

        # inner hello uses the session_id from outer hello
        inner_hello.session_id = outer_hello.session_id

        # Check that the inner ECH extension exists
        inner_ech_ext = inner_hello.extensions.get(ECHClientExtension)
        if inner_ech_ext is None:
            raise AlertIllegalParameter("missing ECH extension in inner hello")
        if inner_ech_ext.ech_client_hello_type != ECHClientHelloType.INNER:
            raise AlertIllegalParameter(
                "received outer ECH client hello type in inner hello"
            )

        # Expand inner extensions
        idx, ext_data = inner_hello.extensions.find(
            ExtensionType.ECH_OUTER_EXTENSIONS
        )
        if ext_data is not None:
            seen = set(inner_hello.extensions.get_types())
            base_extensions = inner_hello.extensions.raw
            inner_extensions = base_extensions[:idx]
            inner_ech_outer_ext = ECHOuterExtension.from_bytes(ext_data)

            for ext_type in inner_ech_outer_ext.data:
                # Since we have confirmed that the ECH extension exists,
                # it is certain that the ECH extension type has been included
                # in 'seen'
                if ext_type in seen:
                    raise AlertIllegalParameter(
                        "received duplicate extension in ECH outer extension"
                    )

                seen.add(ext_type)

                _, ext_data = outer_hello.extensions.find(ext_type)
                if ext_data is None:
                    raise AlertIllegalParameter(
                        "referenced outer extension not found in outer hello"
                    )

                inner_extensions.append((ext_type, ext_data))

            inner_extensions.extend(base_extensions[idx + 1 :])
            inner_hello.extensions = Extensions(inner_extensions)

        # Ensure all versions offered in the inner supported_versions extension
        # are >= TLS 1.3
        supported_vers_ext = inner_hello.extensions.get(
            SupportedVersionsClientExtension
        )
        if supported_vers_ext is None:
            raise AlertIllegalParameter(
                "missing supported versions extension in inner hello"
            )
        for version in supported_vers_ext.data:
            if version < TLSVersion.TLSv1_3:
                raise AlertIllegalParameter(
                    "received inner hello supported versions extension "
                    "contains a version below TLS 1.3"
                )

        return inner_hello

    def _get_ech_aad(
        self,
        outer_hello: ClientHello,
        ech_ext: ECHClientExtension,
    ) -> bytes:
        payload = ech_ext.payload
        ech_ext.payload = bytes(len(payload))
        outer_hello.extensions.replace(ech_ext)
        aad = outer_hello.to_bytes()
        ech_ext.payload = payload
        outer_hello.extensions.replace(ech_ext)
        return aad

    def _apply_ech_acceptance(self, hello: ServerHello, is_hrr: bool) -> None:
        assert self._key_schedule is not None

        client_random = self._client_random
        transcript = self._transcript.copy()
        key_schedule = self._key_schedule

        if is_hrr:
            label = b"hrr ech accept confirmation"

            ech_ext = ECHHRRExtension(bytes(8))
            hello.extensions.append(ech_ext)
            transcript.update_hash(self._pack_message(hello))

            accept_confirmation = key_schedule.ech_accept_confirmation(
                client_random, label, transcript
            )
            ech_ext.data = accept_confirmation
            hello.extensions.replace(ech_ext)
        else:
            label = b"ech accept confirmation"

            server_random = self._server_random
            hello.random = server_random[:-8] + bytes(8)
            transcript.update_hash(self._pack_message(hello))

            accept_confirmation = key_schedule.ech_accept_confirmation(
                client_random, label, transcript
            )
            server_random = server_random[:-8] + accept_confirmation
            self._server_random = server_random
            hello.random = server_random
