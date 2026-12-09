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
import struct
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, TypeVar, Union

from cryptography import exceptions
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from cryptography.hazmat.primitives.ciphers import aead
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from simple_tls.crypto.kdf import hkdf_expand, hkdf_extract
from simple_tls.crypto.utils import strxor

_C = TypeVar("_C", bound="Context")

Buffer = Union[bytes, bytearray, memoryview]
PrivateKeyTypes = Union[
    ec.EllipticCurvePrivateKey,
    x25519.X25519PrivateKey,
    x448.X448PrivateKey,
]
PublicKeyTypes = Union[
    ec.EllipticCurvePublicKey,
    x25519.X25519PublicKey,
    x448.X448PublicKey,
]
AEADContext = Union[aead.AESGCM, aead.ChaCha20Poly1305]
CipherFactory = Callable[[bytes], "Cipher"]


InvalidTag = exceptions.InvalidTag

# Constant

_HPKE_VERSION_V1 = b"HPKE-v1"


class Mode(int, enum.Enum):
    BASE = 0x00
    PSK = 0x01
    AUTH = 0x02
    AUTH_PSK = 0x03


# KDF


class KDF(enum.Enum):
    SHA256 = (0x0001, hashes.SHA256())
    SHA384 = (0x0002, hashes.SHA384())
    SHA512 = (0x0003, hashes.SHA512())

    def __init__(self, kdf_id: int, algorithm: hashes.HashAlgorithm) -> None:
        self._id = kdf_id
        self._algorithm = algorithm

    @property
    def id(self) -> int:
        return self._id

    @property
    def digest_size(self) -> int:
        return self._algorithm.digest_size

    def labeled_extract(
        self,
        salt: bytes,
        label: bytes,
        ikm: bytes,
        suite_id: bytes,
    ) -> bytes:
        ikm = _HPKE_VERSION_V1 + suite_id + label + ikm
        return hkdf_extract(salt, ikm, self._algorithm)

    def labeled_expand(
        self,
        prk: bytes,
        label: bytes,
        labeled_info: bytes,
        length: int,
        suite_id: bytes,
    ) -> bytes:
        labeled_info = (
            struct.pack(">H", length)
            + _HPKE_VERSION_V1
            + suite_id
            + label
            + labeled_info
        )
        return hkdf_expand(prk, labeled_info, length, self._algorithm)

    @classmethod
    def from_id(cls, kdf_id: int) -> KDF:
        for member in cls:  # type: ignore
            if member.id == kdf_id:
                return member
        raise ValueError(f"unsupported HKDF ID: {kdf_id:#x}")

    def __repr__(self) -> str:
        return f"<KDF.{self.name}: {self.id}>"


# KEM


class _KEMBackend(Protocol):
    def generate(self) -> PrivateKeyTypes: ...
    def exchange(
        self, sk_x: PrivateKeyTypes, pk_y: PublicKeyTypes
    ) -> bytes: ...
    def encode_public_key(self, key: PublicKeyTypes) -> bytes: ...
    def decode_public_key(self, data: bytes) -> PublicKeyTypes: ...
    def encode_private_key(self, key: PrivateKeyTypes) -> bytes: ...
    def decode_private_key(self, data: bytes) -> PrivateKeyTypes: ...


class _Weierstrass:
    def __init__(self, curve: ec.EllipticCurve) -> None:
        self._curve = curve

    def generate(self) -> ec.EllipticCurvePrivateKey:
        return ec.generate_private_key(self._curve)

    def exchange(self, sk_x: PrivateKeyTypes, pk_y: PublicKeyTypes) -> bytes:
        if not isinstance(sk_x, ec.EllipticCurvePrivateKey):
            raise TypeError("sk_x must be ec.EllipticCurvePrivateKey")
        if not isinstance(pk_y, ec.EllipticCurvePublicKey):
            raise TypeError("pk_y must be ec.EllipticCurvePublicKey")
        return sk_x.exchange(ec.ECDH(), pk_y)

    def encode_public_key(self, key: PublicKeyTypes) -> bytes:
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise TypeError("pk_x must be ec.EllipticCurvePublicKey")
        return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)

    def decode_public_key(self, data: bytes) -> ec.EllipticCurvePublicKey:
        return ec.EllipticCurvePublicKey.from_encoded_point(self._curve, data)

    def encode_private_key(self, key: PrivateKeyTypes) -> bytes:
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise TypeError("sk_x must be ec.EllipticCurvePrivateKey")
        scalar = key.private_numbers().private_value
        scalar_len = (self._curve.key_size + 7) // 8
        return scalar.to_bytes(scalar_len, "big")

    def decode_private_key(self, data: bytes) -> ec.EllipticCurvePrivateKey:
        scalar = int.from_bytes(data, "big")
        return ec.derive_private_key(scalar, self._curve)


class _X25519:
    def generate(self) -> x25519.X25519PrivateKey:
        return x25519.X25519PrivateKey.generate()

    def exchange(self, sk_x: PrivateKeyTypes, pk_y: PublicKeyTypes) -> bytes:
        if not isinstance(sk_x, x25519.X25519PrivateKey):
            raise TypeError("sk_x must be x25519.X25519PrivateKey")
        if not isinstance(pk_y, x25519.X25519PublicKey):
            raise TypeError("pk_y must be x25519.X25519PublicKey")
        return sk_x.exchange(pk_y)

    def encode_public_key(self, key: PublicKeyTypes) -> bytes:
        if not isinstance(key, x25519.X25519PublicKey):
            raise TypeError("pk_x must be x25519.X25519PublicKey")
        return key.public_bytes(Encoding.Raw, PublicFormat.Raw)

    def decode_public_key(self, data: bytes) -> x25519.X25519PublicKey:
        return x25519.X25519PublicKey.from_public_bytes(data)

    def encode_private_key(self, key: PrivateKeyTypes) -> bytes:
        if not isinstance(key, x25519.X25519PrivateKey):
            raise TypeError("sk_x must be x25519.X25519PrivateKey")
        return key.private_bytes_raw()

    def decode_private_key(self, data: bytes) -> x25519.X25519PrivateKey:
        return x25519.X25519PrivateKey.from_private_bytes(data)


class KEM(enum.Enum):
    P256 = (0x0010, KDF.SHA256, _Weierstrass(ec.SECP256R1()))
    P384 = (0x0011, KDF.SHA384, _Weierstrass(ec.SECP384R1()))
    P521 = (0x0012, KDF.SHA512, _Weierstrass(ec.SECP521R1()))
    X25519 = (0x0020, KDF.SHA256, _X25519())

    def __init__(self, kem_id: int, kdf: KDF, backend: _KEMBackend) -> None:
        self._id = kem_id
        self._kdf = kdf
        self._backend = backend
        self._suite_id = b"KEM" + struct.pack(">H", self._id)

    @property
    def id(self) -> int:
        return self._id

    @property
    def kdf(self) -> KDF:
        return self._kdf

    @property
    def enc_length(self) -> int:
        return self._kdf.digest_size

    def generate(self) -> PrivateKeyTypes:
        return self._backend.generate()

    def decode_public_key(self, data: bytes) -> PublicKeyTypes:
        return self._backend.decode_public_key(data)

    def decode_private_key(self, data: bytes) -> PrivateKeyTypes:
        return self._backend.decode_private_key(data)

    def extract_and_expand(self, dh: bytes, kem_context: bytes) -> bytes:
        n_secret = self.enc_length
        suite_id = self._suite_id
        eae_prk = self._kdf.labeled_extract(b"", b"eae_prk", dh, suite_id)
        return self._kdf.labeled_expand(
            eae_prk, b"shared_secret", kem_context, n_secret, suite_id
        )

    def encap(self, peer_public_key: PublicKeyTypes) -> tuple[bytes, bytes]:
        private_key_ephem = self.generate()
        public_key_ephem = private_key_ephem.public_key()
        dh = self._backend.exchange(private_key_ephem, peer_public_key)
        enc = self._backend.encode_public_key(public_key_ephem)
        kem_context = enc + self._backend.encode_public_key(peer_public_key)
        return self.extract_and_expand(dh, kem_context), enc

    def decap(self, enc: bytes, private_key: PrivateKeyTypes) -> bytes:
        public_key_ephem = self._backend.decode_public_key(enc)
        dh = self._backend.exchange(private_key, public_key_ephem)
        public_key = private_key.public_key()
        kem_context = enc + self._backend.encode_public_key(public_key)
        return self.extract_and_expand(dh, kem_context)

    def auth_encap(
        self,
        peer_public_key: PublicKeyTypes,
        private_key: PrivateKeyTypes,
    ) -> tuple[bytes, bytes]:
        public_key = private_key.public_key()
        private_key_ephem = self.generate()
        public_key_ephem = private_key_ephem.public_key()
        dh = self._backend.exchange(
            private_key_ephem,
            peer_public_key,
        ) + self._backend.exchange(
            private_key,
            peer_public_key,
        )
        enc = self._backend.encode_public_key(public_key_ephem)
        kem_context = (
            enc
            + self._backend.encode_public_key(peer_public_key)
            + self._backend.encode_public_key(public_key)
        )
        return self.extract_and_expand(dh, kem_context), enc

    def auth_decap(
        self,
        enc: bytes,
        private_key: PrivateKeyTypes,
        peer_public_key: PublicKeyTypes,
    ) -> bytes:
        public_key = private_key.public_key()
        public_key_ephem = self._backend.decode_public_key(enc)
        dh = self._backend.exchange(
            private_key,
            public_key_ephem,
        ) + self._backend.exchange(
            private_key,
            peer_public_key,
        )
        kem_context = (
            enc
            + self._backend.encode_public_key(public_key)
            + self._backend.encode_public_key(peer_public_key)
        )
        return self.extract_and_expand(dh, kem_context)

    @classmethod
    def from_id(cls, kem_id: int) -> KEM:
        for member in cls:  # type: ignore
            if member.id == kem_id:
                return member
        raise ValueError(f"unsupported DHKEM ID: {kem_id:#x}")

    def __repr__(self) -> str:
        return f"<KEM.{self.name}: {self.id}>"


# AEAD


class Cipher(Protocol):
    def encrypt(
        self,
        nonce: Buffer,
        data: Buffer,
        associated_data: Buffer | None,
    ) -> bytes: ...
    def decrypt(
        self,
        nonce: Buffer,
        data: Buffer,
        associated_data: Buffer | None,
    ) -> bytes: ...


class _ExportOnlyCipher:
    def __init__(self, key: bytes) -> None:
        pass

    def encrypt(
        self,
        nonce: Buffer,
        data: Buffer,
        associated_data: Buffer | None,
    ) -> bytes:
        raise NotImplementedError()

    def decrypt(
        self,
        nonce: Buffer,
        data: Buffer,
        associated_data: Buffer | None,
    ) -> bytes:
        raise NotImplementedError()


class AEAD(enum.Enum):
    AES_128_GCM = (0x0001, 16, 12, 16, aead.AESGCM)
    AES_256_GCM = (0x0002, 32, 12, 16, aead.AESGCM)
    CHACHA20_POLY1305 = (0x0003, 32, 12, 16, aead.ChaCha20Poly1305)
    EXPORT_ONLY = (0xFFFF, 0, 0, 0, _ExportOnlyCipher)

    def __init__(
        self,
        aead_id: int,
        key_size: int,
        nonce_size: int,
        tag_length: int,
        cipher_factory: CipherFactory,
    ) -> None:
        self._id = aead_id
        self._key_size = key_size
        self._nonce_size = nonce_size
        self._tag_length = tag_length
        self._cipher_factory = cipher_factory

    @property
    def id(self) -> int:
        return self._id

    @property
    def key_size(self) -> int:
        return self._key_size

    @property
    def nonce_size(self) -> int:
        return self._nonce_size

    @property
    def tag_length(self) -> int:
        return self._tag_length

    def get_cipher(self, key: bytes) -> Cipher:
        return self._cipher_factory(key)

    @classmethod
    def from_id(cls, aead_id: int) -> AEAD:
        for member in cls:  # type: ignore
            if member.id == aead_id:
                return member
        raise ValueError(f"unsupported AEAD ID: {aead_id:#x}")

    def __repr__(self) -> str:
        return f"<AEAD.{self.name}: {self.id}>"


# Context


class Context:
    def __init__(
        self,
        kdf: KDF,
        aead: AEAD,
        key: bytes,
        base_nonce: bytes,
        exporter_secret: bytes,
        suite_id: bytes,
    ) -> None:
        # Secret State (Immutable)
        self._kdf = kdf
        self._aead = aead
        self._cipher = aead.get_cipher(key)
        self._base_nonce = base_nonce
        self._exporter_secret = exporter_secret
        self._suite_id = suite_id

        # Mutable State (The Counter)
        self._seq_num = 0

    @property
    def aead_overhead(self) -> int:
        return self._aead.tag_length

    def export(self, exporter_context: bytes, length: int) -> bytes:
        """
        Derives a new secret using the exporter_secret and the KDF.
        """
        exporter_secret = self._exporter_secret
        suite_id = self._suite_id
        return self._kdf.labeled_expand(
            exporter_secret, b"sec", exporter_context, length, suite_id
        )

    def _get_seq_num_bytes(self) -> bytes:
        """
        Return encoded sequence number and increment it.

        :Raises OverflowError: when seq_num > 2**64
        """
        if self._seq_num >= (1 << 64):
            raise OverflowError("sequence number overflow")
        length = self._aead.nonce_size
        seq_num_bytes = self._seq_num.to_bytes(length, "big")
        self._seq_num += 1
        return seq_num_bytes

    def _compute_nonce(self) -> bytes:
        """
        RFC 9180 Logic: Nonce = BaseNonce XOR SequenceNumber
        """
        seq_num_bytes = self._get_seq_num_bytes()
        return strxor(self._base_nonce, seq_num_bytes)


class SenderContext(Context):
    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        nonce = self._compute_nonce()
        ciphertext = self._cipher.encrypt(nonce, plaintext, aad)
        return ciphertext


class ReceiverContext(Context):
    def open(self, ciphertext: bytes, aad: bytes = b"") -> bytes:
        nonce = self._compute_nonce()
        plaintext = self._cipher.decrypt(nonce, ciphertext, aad)
        return plaintext


@dataclass(frozen=True)
class Suite:
    kem: KEM
    kdf: KDF
    aead: AEAD

    def _verify_psk_inputs(self, psk: Buffer, psk_id: Buffer) -> None:
        if not isinstance(psk, bytes):
            raise TypeError("psk must be bytes-like object")
        if not isinstance(psk_id, bytes):
            raise TypeError("psk_id must be bytes-like object")

        default_psk = b""
        default_psk_id = b""
        got_psk = psk != default_psk
        got_psk_id = psk_id != default_psk_id

        if got_psk != got_psk_id:
            raise ValueError("inconsistent PSK inputs")
        if got_psk and len(psk) < 32:
            raise ValueError("the PSK MUST have at least 32 bytes of entropy")

    def _key_schedule(
        self,
        context_cls: type[_C],
        mode: Mode,
        shared_secret: bytes,
        info: bytes,
        psk: bytes = b"",
        psk_id: bytes = b"",
    ) -> _C:
        self._verify_psk_inputs(psk, psk_id)

        kem = self.kem
        kdf = self.kdf
        aead = self.aead
        suite_id = b"HPKE" + struct.pack(">HHH", kem.id, kdf.id, aead.id)

        psk_id_hash = kdf.labeled_extract(
            b"", b"psk_id_hash", psk_id, suite_id
        )
        info_hash = kdf.labeled_extract(b"", b"info_hash", info, suite_id)
        secret = kdf.labeled_extract(shared_secret, b"secret", psk, suite_id)
        key_schedule_context = bytes([mode]) + psk_id_hash + info_hash

        key = kdf.labeled_expand(
            prk=secret,
            label=b"key",
            labeled_info=key_schedule_context,
            length=aead.key_size,
            suite_id=suite_id,
        )
        base_nonce = kdf.labeled_expand(
            prk=secret,
            label=b"base_nonce",
            labeled_info=key_schedule_context,
            length=aead.nonce_size,
            suite_id=suite_id,
        )
        exporter_secret = kdf.labeled_expand(
            prk=secret,
            label=b"exp",
            labeled_info=key_schedule_context,
            length=kdf.digest_size,
            suite_id=suite_id,
        )

        return context_cls(
            kdf=kdf,
            aead=aead,
            key=key,
            base_nonce=base_nonce,
            exporter_secret=exporter_secret,
            suite_id=suite_id,
        )

    def setup_send(
        self,
        peer_public_key: PublicKeyTypes,
        info: bytes,
    ) -> tuple[bytes, SenderContext]:
        shared_secret, enc = self.kem.encap(peer_public_key)
        context = self._key_schedule(
            SenderContext, Mode.BASE, shared_secret, info
        )
        return enc, context

    def setup_recv(
        self,
        enc: bytes,
        private_key: PrivateKeyTypes,
        info: bytes,
    ) -> ReceiverContext:
        shared_secret = self.kem.decap(enc, private_key)
        context = self._key_schedule(
            ReceiverContext, Mode.BASE, shared_secret, info
        )
        return context

    def setup_psk_send(
        self,
        peer_public_key: PublicKeyTypes,
        info: bytes,
        psk: bytes,
        psk_id: bytes,
    ) -> tuple[bytes, SenderContext]:
        shared_secret, enc = self.kem.encap(peer_public_key)
        context = self._key_schedule(
            SenderContext, Mode.PSK, shared_secret, info, psk, psk_id
        )
        return enc, context

    def setup_psk_recv(
        self,
        enc: bytes,
        private_key: PrivateKeyTypes,
        info: bytes,
        psk: bytes,
        psk_id: bytes,
    ) -> ReceiverContext:
        shared_secret = self.kem.decap(enc, private_key)
        context = self._key_schedule(
            ReceiverContext, Mode.PSK, shared_secret, info, psk, psk_id
        )
        return context

    def setup_auth_send(
        self,
        peer_public_key: PublicKeyTypes,
        info: bytes,
        private_key: PrivateKeyTypes,
    ) -> tuple[bytes, SenderContext]:
        shared_secret, enc = self.kem.auth_encap(peer_public_key, private_key)
        context = self._key_schedule(
            SenderContext, Mode.AUTH, shared_secret, info
        )
        return enc, context

    def setup_auth_recv(
        self,
        enc: bytes,
        private_key: PrivateKeyTypes,
        info: bytes,
        peer_public_key: PublicKeyTypes,
    ) -> ReceiverContext:
        shared_secret = self.kem.auth_decap(enc, private_key, peer_public_key)
        context = self._key_schedule(
            ReceiverContext, Mode.AUTH, shared_secret, info
        )
        return context

    def setup_auth_psk_send(
        self,
        peer_public_key: PublicKeyTypes,
        info: bytes,
        private_key: PrivateKeyTypes,
        psk: bytes,
        psk_id: bytes,
    ) -> tuple[bytes, SenderContext]:
        shared_secret, enc = self.kem.auth_encap(peer_public_key, private_key)
        context = self._key_schedule(
            SenderContext, Mode.AUTH_PSK, shared_secret, info, psk, psk_id
        )
        return enc, context

    def setup_auth_psk_recv(
        self,
        enc: bytes,
        private_key: PrivateKeyTypes,
        info: bytes,
        peer_public_key: PublicKeyTypes,
        psk: bytes,
        psk_id: bytes,
    ) -> ReceiverContext:
        shared_secret = self.kem.auth_decap(enc, private_key, peer_public_key)
        context = self._key_schedule(
            ReceiverContext, Mode.AUTH_PSK, shared_secret, info, psk, psk_id
        )
        return context
