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

import ipaddress
from collections.abc import Container, Iterable
from datetime import datetime, timezone
from os import PathLike
from typing import Any, ClassVar, TypeAlias, TypeVar, cast, overload

from cryptography import x509
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.x509.oid import ExtensionOID

from simple_tls.codec import Writer
from simple_tls.compression import ZLIB, ZSTD, Brotli
from simple_tls.crypto.kdf import hkdf_expand, hkdf_extract
from simple_tls.crypto.utils import bytes_to_str, strxor
from simple_tls.crypto.verification import Verifier
from simple_tls.tls.alerts import AlertBadCertificate
from simple_tls.tls.constants import (
    CertificateCompression,
    HandshakeType,
    HashAlgorithm,
    TLSVersion,
)
from simple_tls.tls.enums import Protocol

_T = TypeVar("_T")


Buffer: TypeAlias = bytes | bytearray | memoryview
WritableBuffer: TypeAlias = bytearray | memoryview
StrOrBytesPath: TypeAlias = str | bytes | PathLike[str] | PathLike[bytes]
IPAddress: TypeAlias = ipaddress.IPv4Address | ipaddress.IPv6Address

TLS_VERSIONS = (
    TLSVersion.TLSv1,
    TLSVersion.TLSv1_1,
    TLSVersion.TLSv1_2,
    TLSVersion.TLSv1_3,
)

CERTIFICATE_COMPRESSIONS: tuple[int, ...] = ()
if ZLIB.SUPPORTED:
    CERTIFICATE_COMPRESSIONS += (CertificateCompression.ZLIB,)
if ZSTD.SUPPORTED:
    CERTIFICATE_COMPRESSIONS += (CertificateCompression.ZSTD,)
if Brotli.SUPPORTED:
    CERTIFICATE_COMPRESSIONS += (CertificateCompression.BROTLI,)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@overload
def negotiate(
    supported: Iterable[_T],
    offered: Container[Any] | None,
    exception: None = None,
) -> _T | None: ...


@overload
def negotiate(
    supported: Iterable[_T],
    offered: Container[Any] | None,
    exception: Exception = ...,
) -> _T: ...


def negotiate(
    supported: Iterable[_T],
    offered: Container[Any] | None,
    exception: Exception | None = None,
) -> _T | None:
    if offered is not None:
        for item in supported:
            if item in offered:
                return item
    if exception is not None:
        raise exception
    return None


def check_server_name(server_name: bytes) -> None:
    if not server_name or server_name.startswith(b"."):
        raise ValueError(
            "server_name cannot be an empty or start with a leading dot."
        )
    if len(server_name) > 253:
        raise ValueError("SNI hostname is too long")


def ip_address(server_name: Buffer) -> IPAddress | None:
    server_name_str = bytes_to_str(server_name)
    try:
        return ipaddress.ip_address(server_name_str)
    except ValueError:
        return None


def version_from_wire(protocol: Protocol, version: int) -> TLSVersion:
    if protocol == Protocol.TLS:
        if version in TLS_VERSIONS:
            return TLSVersion(version)
    raise ValueError(f"unknown version {version}")


def version_to_wire(protocol: Protocol, version: int) -> TLSVersion:
    if protocol == Protocol.TLS:
        if version in TLS_VERSIONS:
            return TLSVersion(version)
    raise ValueError(f"unknown version {version}")


def get_algorithm(hash_algorithm: int) -> hashes.HashAlgorithm:
    try:
        return _HASH_ALGORITHMS[hash_algorithm]
    except KeyError:
        raise ValueError(f"Invalid hash_algorithm '{hash_algorithm}'")


def prf(
    secret: bytes,
    label: bytes,
    seed: bytes,
    length: int,
    algorithm: hashes.HashAlgorithm | None,
) -> bytes:
    seed = label + seed

    if algorithm is None:
        secret_len = len(secret)
        s1 = secret[: ((secret_len + 1) // 2)]
        s2 = secret[(secret_len // 2) :]
        p_md5 = _prf_hash(s1, seed, length, hashes.MD5())
        p_sha1 = _prf_hash(s2, seed, length, hashes.SHA1())
        return strxor(p_md5, p_sha1)
    else:
        return _prf_hash(secret, seed, length, algorithm)


def hkdf_expand_label(
    secret: bytes,
    label: bytes,
    data: bytes,
    length: int,
    algorithm: hashes.HashAlgorithm,
) -> bytes:
    """
    TLS 1.3 key derivation function (HKDF-Expand-Label).
    """
    hkdf_label = Writer()
    hkdf_label.write_int(length, 2)
    hkdf_label.write_prefixed_bytes(b"tls13 " + label, 1)
    hkdf_label.write_prefixed_bytes(data, 1)
    info = hkdf_label.tobytes()
    return hkdf_expand(secret, info, length, algorithm)


class MD5SHA1(hashes.HashAlgorithm):
    name = "md5-sha1"
    digest_size = 36
    block_size = 64


class MD5SHA1Hash:
    def __init__(self) -> None:
        self._md5 = hashes.Hash(hashes.MD5())
        self._sha1 = hashes.Hash(hashes.SHA1())
        self._algorithm = MD5SHA1()

    @property
    def algorithm(self) -> hashes.HashAlgorithm:
        return self._algorithm

    def update(self, data: bytes) -> None:
        self._md5.update(data)
        self._sha1.update(data)

    def finalize(self) -> bytes:
        return self._md5.finalize() + self._sha1.finalize()

    def copy(self) -> MD5SHA1Hash:
        new = MD5SHA1Hash()
        new._md5 = self._md5.copy()
        new._sha1 = self._sha1.copy()
        return new


class Transcript:
    def __init__(self) -> None:
        self._buffer = bytearray()
        self._hashes: dict[int | None, hashes.Hash] = {}

    def update_hash(self, data: bytes) -> None:
        self._buffer.extend(data)
        for h in self._hashes.values():
            h.update(data)

    def update_for_hrr(self, hash_algorithm: int) -> None:
        writer = Writer()
        writer.write_int(HandshakeType.MESSAGE_HASH, 1)
        writer.write_prefixed_bytes(self.digest(hash_algorithm), 3)
        self._buffer.clear()
        self._hashes.clear()
        self.update_hash(writer.tobytes())

    def get(self) -> bytes:
        return bytes(self._buffer)

    def digest(self, hash_algorithm: int | None) -> bytes:
        try:
            hashobj = self._hashes[hash_algorithm]
        except KeyError:
            if hash_algorithm is None:
                hashobj = cast(hashes.Hash, MD5SHA1Hash())
            else:
                algorithm = get_algorithm(hash_algorithm)
                hashobj = hashes.Hash(algorithm)

            hashobj.update(self._buffer)  # type: ignore
            self._hashes[hash_algorithm] = hashobj

        return hashobj.copy().finalize()

    def copy(self) -> Transcript:
        cls = self.__class__
        new = cls.__new__(cls)
        new._buffer = self._buffer.copy()
        new._hashes = {
            hashalg: hashobj.copy()
            for hashalg, hashobj in self._hashes.items()
        }
        return new


class KeySchedule:
    def __init__(self, hash_algorithm: int) -> None:
        self._generation = 0
        self._hash_algorithm = hash_algorithm
        self._algorithm = get_algorithm(self._hash_algorithm)
        self._secret = bytes(self.digest_size)
        self._empty_digest = hashes.Hash(self._algorithm).finalize()

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def digest_size(self) -> int:
        return self._algorithm.digest_size

    def certificate_verify_data(
        self,
        context: bytes,
        transcript: Transcript,
    ) -> bytes:
        return (
            (b"\x20" * 64)
            + context
            + b"\x00"
            + transcript.digest(self._hash_algorithm)
        )

    def finished_verify_data(
        self,
        secret: bytes,
        transcript: Transcript,
    ) -> bytes:
        hmac_key = hkdf_expand_label(
            secret=secret,
            label=b"finished",
            data=b"",
            length=self.digest_size,
            algorithm=self._algorithm,
        )
        data = transcript.digest(self._hash_algorithm)
        return hkdf_extract(hmac_key, data, self._algorithm)

    def ech_confirmation(
        self,
        inner_client_random: bytes,
        label: bytes,
        transcript: Transcript,
    ) -> bytes:
        secret = hkdf_extract(b"", inner_client_random, self._algorithm)
        data = transcript.digest(self._hash_algorithm)
        return hkdf_expand_label(
            secret=secret,
            label=label,
            data=data,
            length=8,
            algorithm=self._algorithm,
        )

    def upd_secret(self, secret: bytes) -> bytes:
        return hkdf_expand_label(
            secret=secret,
            label=b"traffic upd",
            data=b"",
            length=self.digest_size,
            algorithm=self._algorithm,
        )

    def resumption_secret(self, secret: bytes, ticket_nonce: bytes) -> bytes:
        return hkdf_expand_label(
            secret=secret,
            label=b"resumption",
            data=ticket_nonce,
            length=self.digest_size,
            algorithm=self._algorithm,
        )

    def derive_secret(self, label: bytes, transcript: Transcript) -> bytes:
        data = transcript.digest(self._hash_algorithm)
        return hkdf_expand_label(
            secret=self._secret,
            label=label,
            data=data,
            length=self.digest_size,
            algorithm=self._algorithm,
        )

    def extract(self, key_material: bytes | None = None) -> None:
        if key_material is None:
            key_material = bytes(self.digest_size)

        if self._generation:
            self._secret = hkdf_expand_label(
                secret=self._secret,
                label=b"derived",
                data=self._empty_digest,
                length=self.digest_size,
                algorithm=self._algorithm,
            )

        self._generation += 1
        self._secret = hkdf_extract(
            self._secret, key_material, self._algorithm
        )


class Validator:
    oid: ClassVar[x509.ObjectIdentifier]

    def __call__(
        self,
        verifier: Verifier,
        ee: x509.Certificate,
        extension: Any,
    ) -> None:
        raise NotImplementedError


class SANValidator(Validator):
    oid = ExtensionOID.SUBJECT_ALTERNATIVE_NAME

    def __init__(self, server_name: Buffer) -> None:
        self._server_name = server_name

    def __call__(
        self,
        verifier: Verifier,
        ee: x509.Certificate,
        extension: x509.Extension[x509.SubjectAlternativeName],
    ) -> None:
        server_name = bytes_to_str(self._server_name)
        ip_addr = ip_address(self._server_name)

        # if IP, compare iPAddress entries
        san = extension.value
        if ip_addr is not None:
            ip_entries = san.get_values_for_type(x509.IPAddress)
            for entry in ip_entries:
                if ip_addr == entry:
                    return
            raise AlertBadCertificate(
                f"IP '{ip_addr}' not covered by {ip_entries}"
            )

        dns_names = san.get_values_for_type(x509.DNSName)
        for dns in dns_names:
            if self._dnsname_match(dns, server_name):
                return
        raise AlertBadCertificate(
            f"server_name '{server_name}' not covered by {dns_names}"
        )

    @staticmethod
    def _dnsname_match(pattern: str, hostname: str) -> bool:
        """
        Basic implementation of wildcard matching per RFC 6125 rules:
        - Only a single wildcard in the left-most label is allowed,
          e.g. *.example.com
        - Wildcard must match at least one char
          (so *.example.com matches foo.example.com but not example.com)
        """
        pattern = pattern.lower()
        hostname = hostname.lower()

        if pattern == hostname:
            return True

        if pattern.count("*") == 0:
            return False

        # simple rules: wildcard only in left-most label
        parts_pat = pattern.split(".")
        parts_host = hostname.split(".")
        if parts_pat[0] != "*" and parts_pat[0].find("*") != -1:
            # only single '*' accepted as entire label
            return False

        # only single wildcard in left-most label
        if parts_pat[0] != "*" or len(parts_pat) != len(parts_host):
            return False
        return parts_pat[1:] == parts_host[1:]


class EKUValidator(Validator):
    oid = ExtensionOID.EXTENDED_KEY_USAGE

    def __init__(self, is_server: bool) -> None:
        if is_server:
            purpose = x509.OID_CLIENT_AUTH
        else:
            purpose = x509.OID_SERVER_AUTH
        self._purpose = purpose

    def __call__(
        self,
        verifier: Verifier,
        ee: x509.Certificate,
        extension: x509.Extension[x509.ExtendedKeyUsage] | None,
    ) -> None:
        if extension is None:
            return

        purpose = self._purpose
        eku = extension.value

        if purpose not in eku:
            raise AlertBadCertificate(f"EKU {ee} not allowed by policy")


# Internal


def _prf_hash(
    secret: bytes,
    seed: bytes,
    length: int,
    algorithm: hashes.HashAlgorithm,
) -> bytes:
    out = []
    prev = seed
    index = 0
    mac = hmac.HMAC(secret, algorithm)
    while index < length:
        a_func = mac.copy()
        a_func.update(prev)
        prev = a_func.finalize()

        m = mac.copy()
        m.update(prev)
        m.update(seed)
        digest = m.finalize()

        n = min(length - index, len(digest))
        out.append(digest[:n])
        index += n

    return b"".join(out)


_HASH_ALGORITHMS: dict[int, hashes.HashAlgorithm] = {
    HashAlgorithm.MD5: hashes.MD5(),
    HashAlgorithm.SHA1: hashes.SHA1(),
    HashAlgorithm.SHA224: hashes.SHA224(),
    HashAlgorithm.SHA256: hashes.SHA256(),
    HashAlgorithm.SHA384: hashes.SHA384(),
    HashAlgorithm.SHA512: hashes.SHA512(),
}
