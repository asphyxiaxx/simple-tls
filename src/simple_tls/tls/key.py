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

from typing import cast

from cryptography import exceptions, x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    padding,
    rsa,
    utils,
)
from cryptography.hazmat.primitives.asymmetric.types import (
    PrivateKeyTypes,
    PublicKeyTypes,
)

from simple_tls.tls.constants import (
    HashAlgorithm,
    NamedGroup,
    SignatureScheme,
    SignatureType,
)
from simple_tls.tls.utils import MD5SHA1, MD5SHA1Hash, get_algorithm


def _get_digest(
    signature_scheme: SignatureScheme | None,
    expected_sigtype: SignatureType,
) -> int:
    if signature_scheme is not None:
        if signature_scheme.signature_type != expected_sigtype:
            raise ValueError(f"invalid signature_scheme '{signature_scheme}'")
        assert signature_scheme.digest is not None
        return signature_scheme.digest
    return HashAlgorithm.SHA1


class InvalidSignature(Exception):
    pass


class BasePrivateKey:
    def public_key(self) -> BasePublicKey:
        raise NotImplementedError

    def sign(
        self,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> bytes:
        raise NotImplementedError


class BasePublicKey:
    def verify(
        self,
        signature: bytes,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> None:
        raise NotImplementedError

    def __eq__(self, other: object) -> bool:
        raise NotImplementedError


class RSAPrivateKey(BasePrivateKey):
    def __init__(self, key: rsa.RSAPrivateKey) -> None:
        self._key = key

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(self._key.public_key())

    def sign(
        self,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> bytes:
        if signature_scheme is not None:
            if signature_scheme.signature_type not in (
                SignatureType.RSA_PKCS1,
                SignatureType.RSA_PSS_RSAE,
                SignatureType.RSA_PSS_PSS,
            ):
                raise ValueError(
                    f"invalid signature_scheme '{signature_scheme}'"
                )

            assert signature_scheme.digest is not None

            signature_type = signature_scheme.signature_type
            algorithm = get_algorithm(signature_scheme.digest)
            hashobj = hashes.Hash(algorithm)
        else:
            signature_type = SignatureType.RSA_PKCS1
            algorithm = cast(hashes.HashAlgorithm, MD5SHA1())
            hashobj = cast(hashes.Hash, MD5SHA1Hash())

        hashobj.update(data)
        data_hash = hashobj.finalize()

        p: padding.AsymmetricPadding
        if signature_type == SignatureType.RSA_PKCS1:
            p = padding.PKCS1v15()
        else:
            p = padding.PSS(
                mgf=padding.MGF1(algorithm),
                salt_length=algorithm.digest_size,
            )

        return self._key.sign(
            data=data_hash,
            padding=p,
            algorithm=utils.Prehashed(algorithm),
        )

    def decrypt(self, ciphertext: bytes) -> bytes | None:
        try:
            return self._key.decrypt(ciphertext, padding.PKCS1v15())
        except ValueError:
            return None

    @property
    def key_size(self) -> int:
        return self._key.key_size


class RSAPublicKey(BasePublicKey):
    def __init__(self, key: rsa.RSAPublicKey) -> None:
        self._key = key

    def verify(
        self,
        signature: bytes,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> None:
        if signature_scheme is not None:
            if signature_scheme.signature_type not in (
                SignatureType.RSA_PKCS1,
                SignatureType.RSA_PSS_RSAE,
                SignatureType.RSA_PSS_PSS,
            ):
                raise ValueError(
                    f"invalid signature_scheme '{signature_scheme}'"
                )

            assert signature_scheme.digest is not None

            signature_type = signature_scheme.signature_type
            algorithm = get_algorithm(signature_scheme.digest)
            hashobj = hashes.Hash(algorithm)
        else:
            signature_type = SignatureType.RSA_PKCS1
            algorithm = cast(hashes.HashAlgorithm, MD5SHA1())
            hashobj = cast(hashes.Hash, MD5SHA1Hash())

        hashobj.update(data)
        data_hash = hashobj.finalize()

        p: padding.AsymmetricPadding
        if signature_type == SignatureType.RSA_PKCS1:
            p = padding.PKCS1v15()
        else:
            p = padding.PSS(
                mgf=padding.MGF1(algorithm),
                salt_length=algorithm.digest_size,
            )

        try:
            self._key.verify(
                signature=signature,
                data=data_hash,
                padding=p,
                algorithm=utils.Prehashed(algorithm),
            )
        except exceptions.InvalidSignature:
            raise InvalidSignature from None

    def encrypt(self, plaintext: bytes) -> bytes:
        return self._key.encrypt(plaintext, padding.PKCS1v15())

    @property
    def key_size(self) -> int:
        return self._key.key_size

    def __eq__(self, other: object) -> bool:
        if isinstance(other, RSAPublicKey):
            return self._key == other._key
        return NotImplemented


class DSAPrivateKey(BasePrivateKey):
    def __init__(self, key: dsa.DSAPrivateKey) -> None:
        self._key = key

    def public_key(self) -> DSAPublicKey:
        return DSAPublicKey(self._key.public_key())

    def sign(
        self,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> bytes:
        digest = _get_digest(signature_scheme, SignatureType.DSA)
        algorithm = get_algorithm(digest)
        return self._key.sign(data, algorithm)

    @property
    def key_size(self) -> int:
        return self._key.key_size


class DSAPublicKey(BasePublicKey):
    def __init__(self, key: dsa.DSAPublicKey) -> None:
        self._key = key

    def verify(
        self,
        signature: bytes,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> None:
        digest = _get_digest(signature_scheme, SignatureType.DSA)
        algorithm = get_algorithm(digest)
        try:
            self._key.verify(signature, data, algorithm)
        except exceptions.InvalidSignature:
            raise InvalidSignature from None

    @property
    def key_size(self) -> int:
        return self._key.key_size

    def __eq__(self, other: object) -> bool:
        if isinstance(other, DSAPublicKey):
            return self._key == other._key
        return NotImplemented


_GROUP_IDS = {
    "secp192r1": NamedGroup.SECP192R1,
    "secp224r1": NamedGroup.SECP224R1,
    "secp256r1": NamedGroup.SECP256R1,
    "secp384r1": NamedGroup.SECP384R1,
    "secp521r1": NamedGroup.SECP521R1,
}


def _get_curve_group(curve: ec.EllipticCurve) -> NamedGroup:
    try:
        return _GROUP_IDS[curve.name]
    except KeyError:
        raise ValueError(f"unsupported curve '{curve.name}'")


class ECPrivateKey(BasePrivateKey):
    def __init__(self, key: ec.EllipticCurvePrivateKey) -> None:
        self._key = key

    def public_key(self) -> ECPublicKey:
        return ECPublicKey(self._key.public_key())

    def sign(
        self, data: bytes, signature_scheme: SignatureScheme | None
    ) -> bytes:
        digest = _get_digest(signature_scheme, SignatureType.ECDSA)
        algorithm = get_algorithm(digest)
        return self._key.sign(data, ec.ECDSA(algorithm))

    @property
    def group(self) -> NamedGroup:
        return _get_curve_group(self._key.curve)


class ECPublicKey(BasePublicKey):
    def __init__(self, key: ec.EllipticCurvePublicKey) -> None:
        self._key = key

    def verify(
        self,
        signature: bytes,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> None:
        digest = _get_digest(signature_scheme, SignatureType.ECDSA)
        algorithm = get_algorithm(digest)
        try:
            self._key.verify(signature, data, ec.ECDSA(algorithm))
        except exceptions.InvalidSignature:
            raise InvalidSignature from None

    @property
    def group(self) -> NamedGroup:
        return _get_curve_group(self._key.curve)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ECPublicKey):
            return self._key == other._key
        return NotImplemented


class Ed25519PrivateKey(BasePrivateKey):
    def __init__(self, key: ed25519.Ed25519PrivateKey) -> None:
        self._key = key

    def public_key(self) -> Ed25519PublicKey:
        return Ed25519PublicKey(self._key.public_key())

    def sign(
        self,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> bytes:
        if signature_scheme != SignatureScheme.ED25519:
            raise ValueError(f"invalid signature_scheme '{signature_scheme}'")
        return self._key.sign(data)


class Ed25519PublicKey(BasePublicKey):
    def __init__(self, key: ed25519.Ed25519PublicKey) -> None:
        self._key = key

    def verify(
        self,
        signature: bytes,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> None:
        if signature_scheme != SignatureScheme.ED25519:
            raise ValueError(f"invalid signature_scheme '{signature_scheme}'")
        try:
            self._key.verify(signature, data)
        except exceptions.InvalidSignature:
            raise InvalidSignature from None

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Ed25519PublicKey):
            return self._key == other._key
        return NotImplemented


class Ed448PrivateKey(BasePrivateKey):
    def __init__(self, key: ed448.Ed448PrivateKey) -> None:
        self._key = key

    def public_key(self) -> Ed448PublicKey:
        return Ed448PublicKey(self._key.public_key())

    def sign(
        self,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> bytes:
        if signature_scheme != SignatureScheme.ED448:
            raise ValueError(f"invalid signature_scheme '{signature_scheme}'")
        return self._key.sign(data)


class Ed448PublicKey(BasePublicKey):
    def __init__(self, key: ed448.Ed448PublicKey) -> None:
        self._key = key

    def verify(
        self,
        signature: bytes,
        data: bytes,
        signature_scheme: SignatureScheme | None,
    ) -> None:
        if signature_scheme != SignatureScheme.ED448:
            raise ValueError(f"invalid signature_scheme '{signature_scheme}'")
        try:
            self._key.verify(signature, data)
        except exceptions.InvalidSignature:
            raise InvalidSignature from None

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Ed448PublicKey):
            return self._key == other._key
        return NotImplemented


def map_public_key(public_key: PublicKeyTypes) -> BasePublicKey:
    if isinstance(public_key, rsa.RSAPublicKey):
        return RSAPublicKey(public_key)
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return ECPublicKey(public_key)
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return Ed25519PublicKey(public_key)
    if isinstance(public_key, ed448.Ed448PublicKey):
        return Ed448PublicKey(public_key)
    if isinstance(public_key, dsa.DSAPublicKey):
        return DSAPublicKey(public_key)
    raise TypeError("unsupported public key type")


def map_private_key(private_key: PrivateKeyTypes) -> BasePrivateKey:
    if isinstance(private_key, rsa.RSAPrivateKey):
        return RSAPrivateKey(private_key)
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        return ECPrivateKey(private_key)
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return Ed25519PrivateKey(private_key)
    if isinstance(private_key, ed448.Ed448PrivateKey):
        return Ed448PrivateKey(private_key)
    if isinstance(private_key, dsa.DSAPrivateKey):
        return DSAPrivateKey(private_key)
    raise TypeError("unsupported private key type")


def load_certificate_public_key(
    certificate: x509.Certificate,
) -> BasePublicKey:
    return map_public_key(certificate.public_key())


def key_matches_certificate(
    certificate: x509.Certificate,
    private_key: BasePrivateKey,
) -> bool:
    public_key = load_certificate_public_key(certificate)
    return public_key == private_key.public_key()


ECDSA_SIGNATURE_SCHEMES = (
    SignatureScheme.ECDSA_SHA224,
    SignatureScheme.ECDSA_SHA1,
    SignatureScheme.ECDSA_SECP521R1_SHA512,
    SignatureScheme.ECDSA_SECP384R1_SHA384,
    SignatureScheme.ECDSA_SECP256R1_SHA256,
)
DSA_SIGNATURE_SCHEMES = (
    SignatureScheme.DSA_SHA512,
    SignatureScheme.DSA_SHA384,
    SignatureScheme.DSA_SHA256,
    SignatureScheme.DSA_SHA224,
    SignatureScheme.DSA_SHA1,
)
RSA_PKCS1_SIGNATURE_SCHEMES = (
    SignatureScheme.RSA_PKCS1_SHA512,
    SignatureScheme.RSA_PKCS1_SHA384,
    SignatureScheme.RSA_PKCS1_SHA256,
    SignatureScheme.RSA_PKCS1_SHA224,
    SignatureScheme.RSA_PKCS1_SHA1,
)
RSA_PSS_RSAE_SIGNATURE_SCHEMES = (
    SignatureScheme.RSA_PSS_RSAE_SHA512,
    SignatureScheme.RSA_PSS_RSAE_SHA384,
    SignatureScheme.RSA_PSS_RSAE_SHA256,
)
RSA_PSS_PSS_SIGNATURE_SCHEMES = (
    SignatureScheme.RSA_PSS_PSS_SHA512,
    SignatureScheme.RSA_PSS_PSS_SHA384,
    SignatureScheme.RSA_PSS_PSS_SHA256,
)
RSA_SIGNATURE_SCHEMES = (
    RSA_PKCS1_SIGNATURE_SCHEMES
    + RSA_PSS_RSAE_SIGNATURE_SCHEMES
    + RSA_PSS_PSS_SIGNATURE_SCHEMES
)
EDDSA_SIGNATURE_SCHEMES = (
    SignatureScheme.ED25519,
    SignatureScheme.ED448,
)
SIGNATURE_SCHEMES = (
    RSA_SIGNATURE_SCHEMES
    + DSA_SIGNATURE_SCHEMES
    + ECDSA_SIGNATURE_SCHEMES
    + EDDSA_SIGNATURE_SCHEMES
)
