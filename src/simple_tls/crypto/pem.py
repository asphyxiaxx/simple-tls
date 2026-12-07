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

import binascii
import re
from dataclasses import dataclass
from typing import TypeAlias, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

__all__ = ["decode", "encode"]


Buffer: TypeAlias = Union[bytes, bytearray, memoryview]

_PEM_RC = re.compile(
    b"-----BEGIN (?P<label>.*?)-----"  # Header
    b"[\\r\\n]+"  # Flexible line endings
    b"(?P<content>.*?)"  # Body
    b"[\\r\\n]+-----END (?P=label)-----",  # Footer:
    flags=re.DOTALL,
)
_DEK_INFO = b"DEK-Info"
_PROC_TYPE_4_ENCRYPTED = b"Proc-Type: 4,ENCRYPTED"


def encode(data: Buffer, marker: Buffer) -> bytes:
    begin_boundary = b"-----BEGIN " + marker + b"-----"
    end_boundary = b"-----END " + marker + b"-----\n"
    out = [begin_boundary]

    width = 48
    out.extend(
        binascii.b2a_base64(data[i : i + width], newline=False)
        for i in range(0, len(data), width)
    )
    out.append(end_boundary)
    return b"\n".join(out)


@dataclass(frozen=True)
class Result:
    data: bytes
    marker: bytes
    encoded: bool
    endpos: int


def decode(
    data: Buffer, password: bytes | None = None, pos: int = 0
) -> Result:
    m = _PEM_RC.search(data, pos=pos)
    if m is None:
        raise ValueError("PEM boundary not found")

    marker = m["label"]
    raw_content = m["content"].strip()
    if not raw_content:
        raise ValueError("PEM content is empty")

    lines = [line.rstrip(b"\r") for line in raw_content.split(b"\n")]

    if lines[0].startswith(_PROC_TYPE_4_ENCRYPTED):
        if password is None:
            raise ValueError("PEM is encrypted but password is not provided")
        if len(lines) <= 2:
            raise ValueError("PEM structure is malformed")

        label, sep, info = lines[1].partition(b":")
        if not sep or label != _DEK_INFO:
            raise ValueError("PEM decryption format not supported")

        enc_algo, sep, hex_salt = info.partition(b",")
        if not sep or not hex_salt:
            raise ValueError("PEM DEK-Info is invalid")

        cipher_spec = _PEM_CIPHERS.get(enc_algo)
        if cipher_spec is None:
            algo_name = enc_algo.decode("ascii", errors="replace")
            raise ValueError(
                f"PEM decryption algorithm '{algo_name}' is not supported"
            )

        salt = binascii.unhexlify(hex_salt)
        cipher_alg = _PEM_CIPHERS[enc_algo].get_algorithm(password, salt[:8])
        mode = _PEM_CIPHERS[enc_algo].get_mode(salt)
        b64_lines = lines[2:]
    else:
        cipher_alg = None
        mode = None
        b64_lines = lines

    payload = binascii.a2b_base64(b"".join(b64_lines))

    if cipher_alg is not None and mode is not None:
        encoded = True
        decryptor = Cipher(cipher_alg, mode).decryptor()

        if isinstance(mode, modes.CBC):
            decrypted = decryptor.update(payload) + decryptor.finalize()
            unpadder = PKCS7(cipher_alg.block_size).unpadder()
            output = unpadder.update(decrypted) + unpadder.finalize()
        else:
            output = decryptor.update(payload)
    else:
        encoded = False
        output = payload

    return Result(output, marker, encoded, m.end())


def _evp_bytes_to_key(
    password: bytes,
    salt: bytes | None,
    key_len: int,
    iv_len: int,
    algorithm: hashes.HashAlgorithm | None = None,
    iterations: int = 1,
) -> tuple[bytes, bytes]:
    """
    OpenSSL-compatible EVP_BytesToKey implementation.

    :param bytes password: password bytes
    :param bytes salt: 8 bytes salt or None
    :param int key_len: desired key length
    :param int iv_len: desired IV length
    :param str digest: hash name (default: md5)
    :param int iterations: number of hash iterations (default: 1)
    :return: (key, iv)
    """

    if salt is not None and len(salt) != 8:
        raise ValueError("salt must be 8 bytes or None")

    if algorithm is None:
        algorithm = hashes.MD5()

    hashobj = hashes.Hash(algorithm)
    derived = []
    derived_bytes_count = 0
    prev = b""

    while derived_bytes_count < key_len + iv_len:
        h = hashobj.copy()
        h.update(prev)
        h.update(password)
        if salt:
            h.update(salt)
        digest_bytes = h.finalize()

        # Additional iterations
        for _ in range(1, iterations):
            h = hashobj.copy()
            h.update(digest_bytes)
            digest_bytes = h.finalize()

        derived.append(digest_bytes)
        prev = digest_bytes
        derived_bytes_count += len(digest_bytes)

    out = b"".join(derived)
    key = out[:key_len]
    iv = out[key_len : key_len + iv_len]
    return key, iv


@dataclass(frozen=True)
class _PEMCipher:
    key_len: int
    algorithm: type[algorithms.AES]
    mode: type[modes.CBC] | type[modes.GCM]

    def get_algorithm(self, password: bytes, salt: bytes) -> algorithms.AES:
        key, _ = _evp_bytes_to_key(password, salt, self.key_len, 0)
        return self.algorithm(key)

    def get_mode(self, iv: bytes) -> modes.CBC | modes.GCM:
        return self.mode(iv)


_PEM_CIPHERS: dict[bytes, _PEMCipher] = {
    b"AES-128-CBC": _PEMCipher(16, algorithms.AES, modes.CBC),
    b"AES-192-CBC": _PEMCipher(24, algorithms.AES, modes.CBC),
    b"AES-256-CBC": _PEMCipher(32, algorithms.AES, modes.CBC),
    b"id-aes256-gcm": _PEMCipher(32, algorithms.AES, modes.GCM),
}
