from __future__ import annotations

import binascii
import os
import ssl as _ssl
import sys
from base64 import b64decode
from collections.abc import Callable, Iterable
from ipaddress import IPv6Address
from os import PathLike
from typing import TYPE_CHECKING, Any, TypeAlias, TypeVar, Union, cast

from cryptography import x509

from simple_tls import tls
from simple_tls.crypto.utils import bytes_to_int
from simple_tls.tls.extensions import ECHConfig

from ._constants import ECHStatus, SSLErrorNumber, TLSVersion, _SSLMethod
from ._exceptions import (
    SSLCertVerificationError,
    SSLECHRejectedError,
    SSLError,
)

if TYPE_CHECKING:
    from ._connection import SSLConnection
    from ._context import SSLContext
    from ._object import SSLObject
    from ._session import SSLSession
    from ._socket import SSLSocket

if sys.version_info < (3, 12):
    from typing_extensions import Buffer
else:
    from collections.abc import Buffer


_E = TypeVar("_E", bound="SSLError")

ReadableBuffer: TypeAlias = Buffer
WritableBuffer: TypeAlias = Buffer
StrOrBytesPath: TypeAlias = str | bytes | PathLike[str] | PathLike[bytes]

PCTRTT: TypeAlias = tuple[tuple[str, str], ...]
PCTRTTT: TypeAlias = tuple[PCTRTT, ...]

PeerCertRetDictType: TypeAlias = dict[str, str | PCTRTTT | PCTRTT]
PeerCertRetType: TypeAlias = PeerCertRetDictType | bytes | None

PSKClientCbType: TypeAlias = Callable[[str | None], tuple[str | None, bytes]]
PSKServerCbType: TypeAlias = Callable[[str | None], bytes]

PasswordType: TypeAlias = (
    Callable[[], str | bytes | bytearray] | str | bytes | bytearray
)
SrvnmeCbType: TypeAlias = Callable[
    [Union["SSLSocket", "SSLObject"], str | None, "SSLContext"], int | None
]
ECHStatusType: TypeAlias = tuple[ECHStatus, str | None, str | None]

# =============================================================================

DefaultVerifyPaths = _ssl.DefaultVerifyPaths

RAND_status = _ssl.RAND_status
RAND_bytes = _ssl.RAND_bytes
RAND_add = _ssl.RAND_add

PEM_cert_to_DER_cert = _ssl.PEM_cert_to_DER_cert
DER_cert_to_PEM_cert = _ssl.DER_cert_to_PEM_cert

cert_time_to_seconds = _ssl.cert_time_to_seconds
get_default_verify_paths = _ssl.get_default_verify_paths

if sys.platform == "win32":
    enum_certificates = _ssl.enum_certificates


MINIMUM_VERSION_SUPPORTED = TLSVersion.TLSv1
MAXIMUM_VERSION_SUPPORTED = TLSVersion.TLSv1_3

_PROTOCOL_NAMES = {v: n for n, v in _SSLMethod.__members__.items()}


def get_protocol_name(protocol_code: int) -> str:
    return _PROTOCOL_NAMES.get(protocol_code, "<unknown>")  # type: ignore


def certificate_is_ca(certificate: x509.Certificate) -> bool:
    if certificate.version == x509.Version.v1:
        return certificate.issuer == certificate.subject
    try:
        ba = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound:
        return False
    else:
        return ba.ca


def parse_certificate(certificate: x509.Certificate) -> PeerCertRetDictType:
    gmt_fmt = "%b %e %H:%M:%S %Y GMT"
    out: dict[str, Any] = {
        "subject": _parse_name(certificate.subject),
        "issuer": _parse_name(certificate.issuer),
        "version": certificate.version.value + 1,
        "serialNumber": f"{certificate.serial_number:02X}",
        "notBefore": certificate.not_valid_before_utc.strftime(gmt_fmt),
        "notAfter": certificate.not_valid_after_utc.strftime(gmt_fmt),
    }

    exts = certificate.extensions

    try:
        san_ext = exts.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        pass
    else:
        san = _parse_general_names(san_ext.value)
        if san:
            out["subjectAltName"] = san

    try:
        crl_ext = exts.get_extension_for_class(x509.CRLDistributionPoints)
    except x509.ExtensionNotFound:
        pass
    else:
        crls = tuple(
            name.value
            for identifier in crl_ext.value
            if identifier.full_name is not None
            for name in identifier.full_name
            if isinstance(name, x509.UniformResourceIdentifier)
        )
        if crls:
            out["crlDistributionPoints"] = crls

    try:
        aia_ext = exts.get_extension_for_class(x509.AuthorityInformationAccess)
    except x509.ExtensionNotFound:
        pass
    else:
        ocsp = []
        ca_issuers = []
        for ad in aia_ext.value:
            ad = cast(x509.AccessDescription, ad)
            if isinstance(ad.access_location, x509.UniformResourceIdentifier):
                if ad.access_method == x509.OID_OCSP:
                    ocsp.append(ad.access_location.value)
                elif ad.access_method == x509.OID_CA_ISSUERS:
                    ca_issuers.append(ad.access_location.value)
        if ocsp:
            out["OCSP"] = tuple(ocsp)
        if ca_issuers:
            out["caIssuers"] = tuple(ca_issuers)

    return out


def load_der_x509_certificates(data: bytes) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    offset = 0
    data_len = len(data)

    while offset < data_len:
        try:
            cert_len = _read_der_element_length(data, offset)
            cert_bytes = data[offset : offset + cert_len]
            certificate = x509.load_der_x509_certificate(cert_bytes)
        except ValueError as exc:
            raise set_err(SSLError, str(exc), "ASN1", errno=123) from None

        certs.append(certificate)
        offset += cert_len

    return certs


def load_pem_x509_certificates(data: bytes) -> list[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificates(data)
    except ValueError:
        raise set_err(SSLError, "PEM lib", "PEM", errno=100) from None


def has_valid_first_pem_cert(data: bytes) -> bool:
    end_marker = b"-----END CERTIFICATE-----"
    end_idx = data.find(end_marker)
    if end_idx == -1:
        return False
    first_block = data[: end_idx + len(end_marker)]
    try:
        x509.load_pem_x509_certificate(first_block)
        return True
    except ValueError:
        return False


def has_valid_first_der_cert(data: bytes) -> bool:
    try:
        first_len = _read_der_element_length(data, offset=0)
        first_cert = data[:first_len]
        x509.load_der_x509_certificate(first_cert)
        return True
    except ValueError:
        return False


def resolve_password(password: PasswordType | None) -> bytes | None:
    if password is None:
        return None
    is_callable = False
    if callable(password):
        is_callable = True
        password = password()
    if isinstance(password, str):
        if len(password) > 1024:
            raise ValueError("password cannot be longer than 1024 bytes")
        return password.encode("utf-8")
    if isinstance(password, Buffer):
        if len(password) > 1024:
            raise ValueError("password cannot be longer than 1024 bytes")
        return bytes(password)
    if is_callable:
        raise TypeError("password callable must return a string")
    raise ValueError("password should be a string or callable")


def has_encrypted_pem_header(key_pem: bytes) -> bool:
    """Quick structural check for common encrypted PEM markers/headers."""
    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in key_pem:
        return True
    if b"Proc-Type: 4,ENCRYPTED" in key_pem:
        return True
    return False


def fsdecode(path: StrOrBytesPath, name: str) -> str:
    try:
        return os.fsdecode(path)
    except TypeError:
        raise TypeError(f"{name} should be a valid filesystem path") from None


def get_cipher(cipher_suite: tls.CipherSuite) -> _ssl._Cipher:
    desc: list[str] = []
    meta = cipher_suite.meta

    name = _OPENSSL_CIPHER_NAMES[cipher_suite]
    desc.append(f"{name:<31}")

    protocol, ver = _OPENSSL_VERSION_NAMES[meta.minimum_version]
    desc.append(f"{ver:<8}")

    kea, kx = _OPENSSL_KEA_NAMES[meta.kea]
    desc.append(f"Kx={kx:<9}")

    auth, au = _OPENSSL_AUTH_NAMES[meta.auth]
    desc.append(f"Au={au:<6}")

    symmetric, enc = _OPENSSL_SYMMETRIC_NAMES[meta.symmetric]
    desc.append(f"Enc={enc:<23}")

    if meta.digest is not None:
        assert not meta.aead
        digest, mac = _OPENSSL_DIGEST_NAMES[meta.digest]
    else:
        assert meta.aead
        digest = None
        mac = "AEAD"

    desc.append(f"Mac={mac}")

    return {
        "id": (0x03000000 | cipher_suite),
        "name": name,
        "protocol": protocol,
        "description": "".join(desc),
        "strength_bits": meta.strength_bits,
        "alg_bits": meta.alg_bits,
        "aead": meta.aead,
        "symmetric": symmetric,  # type: ignore
        "digest": digest,
        "kea": kea,
        "auth": auth,
    }


def get_cipher_tuple(cipher_suite: tls.CipherSuite) -> tuple[str, str, int]:
    cipher = get_cipher(cipher_suite)
    return (cipher["name"], cipher["protocol"], cipher["alg_bits"])


def get_default_ciphers() -> list[tls.CipherSuite]:
    return parse_cipher_string("DEFAULT")


def parse_cipher_string(cipher_str: str) -> list[tls.CipherSuite]:
    """
    Passes the string to the underlying OpenSSL engine via Python's ssl module
    and returns the actual list of cryptographic suites that result from the
    rules.
    """
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.set_ciphers(cipher_str)
    except _ssl.SSLError as exc:
        raise SSLError(*exc.args)

    cipher_suites: list[tls.CipherSuite] = []
    for cipher in ctx.get_ciphers():
        cipher_iana_id = cipher["id"] & 0xFFFF
        try:
            cipher_suite = tls.CipherSuite(cipher_iana_id)
        except ValueError:
            continue
        cipher_suites.append(cipher_suite)
    return cipher_suites


def load_ech_config(data: ReadableBuffer) -> bytes:
    data = bytes(data)

    if data or len(data) % 4 == 0:
        try:
            data = b64decode(data, validate=True)
        except (ValueError, binascii.Error):
            pass

    if len(data) < 2:
        raise set_err(SSLError, "invalid ech config data", "SSL", errno=0)

    entries_length = bytes_to_int(data[:2])
    entries_bytes = data[2:]

    if entries_length != len(entries_bytes) or entries_length == 0:
        raise set_err(SSLError, "invalid ech config data", "SSL", errno=0)

    offset = 0
    while offset < entries_length:
        if offset + 4 > entries_length:
            raise set_err(SSLError, "invalid ech config data", "SSL", errno=0)

        entry_len_bytes = entries_bytes[offset + 2 : offset + 4]
        entry_len = bytes_to_int(entry_len_bytes)
        entry_end = offset + 4 + entry_len

        if entry_end > entries_length:
            raise set_err(SSLError, "invalid ech config data", "SSL", errno=0)

        entry_bytes = entries_bytes[offset:entry_end]
        offset = entry_end
        try:
            ech_config = ECHConfig.from_bytes(entry_bytes)
        except Exception:
            break
        if ech_config.supported():
            return data

    raise set_err(SSLError, "invalid ech config data", "SSL", errno=0)


def map_alerts(sslobj: SSLConnection | None, alert: tls.TLSAlert) -> SSLError:
    err: SSLError

    if alert.description == tls.AlertDescription.ECH_REQUIRED:
        err = set_err(
            SSLECHRejectedError,
            "ech required",
            library="SSL",
            reason="ECH_REQUIRED",
            errno=SSLErrorNumber.SSL_ERROR_ECH_REJECTED,
        )
        if sslobj is not None:
            err.retry_config = sslobj.get_ech_retry_config()
        return err

    if isinstance(alert, tls.TLSLocalAlert) and alert.description in (
        tls.AlertDescription.UNKNOWN_CA,
        tls.AlertDescription.CERTIFICATE_EXPIRED,
        tls.AlertDescription.BAD_CERTIFICATE,
    ):
        err = set_err(
            SSLCertVerificationError,
            "certificate verify failed",
            library="SSL",
            reason="CERTIFICATE_VERIFY_FAILED",
        )
        err.verify_code = 20
        err.verify_message = str(alert.reason)
        return err

    try:
        message, reason = _ERROR_REASONS[alert.description]
    except KeyError:
        message = str(alert.reason)
        reason = None

    return set_err(
        SSLError,
        message,
        library="SSL",
        reason=reason,
        errno=SSLErrorNumber.SSL_ERROR_SSL,
    )


def set_err(
    cls: type[_E],
    message: str,
    library: str | None = None,
    reason: str | None = None,
    errno: int | None = None,
) -> _E:
    if library is not None:
        if reason is not None:
            err = f"[{library}: {reason}] {message}"
        else:
            err = f"[{library}] {message}"
    else:
        err = message

    self = cls(errno, err)
    self.library = library  # type: ignore
    self.reason = reason  # type: ignore
    return self


def check_sslobject_params(
    server_side: bool,
    context: SSLContext,
    server_hostname: str | ReadableBuffer | None = None,
    session: SSLSession | None = None,
    ech_config: bytes | None = None,
) -> None:
    """Raises a ValueError if SSLObject._create() parameters aren't valid."""
    if server_side:
        if server_hostname:
            raise ValueError(
                "server_hostname can only be specified in client mode"
            )
        if session is not None:
            raise ValueError("session can only be specified in client mode")
        if ech_config is not None:
            raise ValueError("ech_config can only be specified in client mode")
    if context.check_hostname and not server_hostname:
        raise ValueError("check_hostname requires server_hostname")


# Internal

_ERROR_REASONS: dict[int, tuple[str, str]] = {
    tls.AlertDescription.BAD_RECORD_MAC: (
        "decryption failed or bad record mac",
        "DECRYPTION_FAILED_OR_BAD_RECORD_MAC",
    ),
    tls.AlertDescription.HANDSHAKE_FAILURE: (
        "tls alert handshake failure",
        "TLS_ALERT_HANDSHAKE_FAILURE",
    ),
    tls.AlertDescription.INTERNAL_ERROR: (
        "tlsv1 alert internal error",
        "TLSV1_ALERT_INTERNAL_ERROR",
    ),
    tls.AlertDescription.ACCESS_DENIED: (
        "tlsv1 alert access denied",
        "TLSV1_ALERT_ACCESS_DENIED",
    ),
    tls.AlertDescription.UNKNOWN_CA: (
        "tlsv1 alert unknown ca",
        "TLSV1_ALERT_UNKNOWN_CA",
    ),
}


_OPENSSL_VERSION_NAMES: dict[int, tuple[str, str]] = {
    tls.TLSVersion.TLSv1: ("TLSv1.0", "TLSv1"),
    tls.TLSVersion.TLSv1_1: ("TLSv1.1", "TLSv1.1"),
    tls.TLSVersion.TLSv1_2: ("TLSv1.2", "TLSv1.2"),
    tls.TLSVersion.TLSv1_3: ("TLSv1.3", "TLSv1.3"),
}

_OPENSSL_DIGEST_NAMES: dict[int, tuple[str, str]] = {
    tls.HashAlgorithm.MD5: ("md5", "MD5"),
    tls.HashAlgorithm.SHA1: ("sha1", "SHA1"),
    tls.HashAlgorithm.SHA256: ("sha256", "SHA256"),
    tls.HashAlgorithm.SHA384: ("sha384", "SHA384"),
}

_OPENSSL_SYMMETRIC_NAMES: dict[int, tuple[str | None, str]] = {
    tls.Symmetric.NULL: (None, "None"),
    tls.Symmetric.RC4_128: ("rc4", "RC4(128)"),
    tls.Symmetric.TRIPLE_DES_EDE_CBC: ("des-ede3-cbc", "3DES(168)"),
    tls.Symmetric.AES_128_CBC: ("aes-128-cbc", "AES(128)"),
    tls.Symmetric.AES_256_CBC: ("aes-256-cbc", "AES(256)"),
    tls.Symmetric.AES_128_GCM: ("aes-128-gcm", "AESGCM(128)"),
    tls.Symmetric.AES_256_GCM: ("aes-256-gcm", "AESGCM(256)"),
    tls.Symmetric.AES_128_CCM: ("aes-128-ccm", "AESCCM(128)"),
    tls.Symmetric.AES_256_CCM: ("aes-256-ccm", "AESCCM(256)"),
    tls.Symmetric.AES_128_CCM_8: ("aes-128-ccm", "AESCCM8(128)"),
    tls.Symmetric.AES_256_CCM_8: ("aes-256-ccm", "AESCCM8(256)"),
    tls.Symmetric.CHACHA20_POLY1305: (
        "chacha20-poly1305",
        "CHACHA20/POLY1305(256)",
    ),
}

_OPENSSL_KEA_NAMES: dict[int, tuple[str, str]] = {
    tls.KeyExchange.RSA: ("kx-rsa", "RSA"),
    tls.KeyExchange.DHE: ("kx-dhe", "DH"),
    tls.KeyExchange.ECDHE: ("kx-ecdhe", "ECDH"),
    tls.KeyExchange.NONE: ("kx-any", "any"),
}

_OPENSSL_AUTH_NAMES: dict[int, tuple[str, str]] = {
    tls.Authentication.ANON: ("auth-null", "None"),
    tls.Authentication.DSS: ("auth-dss", "DSS"),
    tls.Authentication.ECDSA: ("auth-ecdsa", "ECDSA"),
    tls.Authentication.RSA: ("auth-rsa", "RSA"),
    tls.Authentication.NONE: ("auth-any", "any"),
}

# ruff: disable[E501]

_OPENSSL_CIPHER_NAMES: dict[int, str] = {
    tls.CipherSuite.TLS_RSA_WITH_NULL_MD5: "NULL-MD5",
    tls.CipherSuite.TLS_RSA_WITH_NULL_SHA: "NULL-SHA",
    tls.CipherSuite.TLS_RSA_WITH_NULL_SHA256: "NULL-SHA256",
    tls.CipherSuite.TLS_RSA_WITH_RC4_128_MD5: "RC4-MD5",
    tls.CipherSuite.TLS_RSA_WITH_RC4_128_SHA: "RC4-SHA",
    tls.CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA: "DES-CBC3-SHA",
    tls.CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA: "AES128-SHA",
    tls.CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA: "AES256-SHA",
    tls.CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256: "AES128-SHA256",
    tls.CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256: "AES256-SHA256",
    tls.CipherSuite.TLS_RSA_WITH_AES_128_CCM: "AES128-CCM",
    tls.CipherSuite.TLS_RSA_WITH_AES_256_CCM: "AES256-CCM",
    tls.CipherSuite.TLS_RSA_WITH_AES_128_CCM_8: "AES128-CCM8",
    tls.CipherSuite.TLS_RSA_WITH_AES_256_CCM_8: "AES256-CCM8",
    tls.CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256: "AES128-GCM-SHA256",
    tls.CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384: "AES256-GCM-SHA384",
    tls.CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA: "DHE-DSS-DES-CBC3-SHA",
    tls.CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA: "DHE-DSS-AES128-SHA",
    tls.CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA: "DHE-DSS-AES256-SHA",
    tls.CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256: "DHE-DSS-AES128-SHA256",
    tls.CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256: "DHE-DSS-AES256-SHA256",
    tls.CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256: "DHE-DSS-AES128-GCM-SHA256",
    tls.CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384: "DHE-DSS-AES256-GCM-SHA384",
    tls.CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA: "DHE-RSA-DES-CBC3-SHA",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA: "DHE-RSA-AES128-SHA",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA: "DHE-RSA-AES256-SHA",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256: "DHE-RSA-AES128-SHA256",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256: "DHE-RSA-AES256-SHA256",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM: "DHE-RSA-AES128-CCM",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM: "DHE-RSA-AES256-CCM",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8: "DHE-RSA-AES128-CCM8",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8: "DHE-RSA-AES256-CCM8",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256: "DHE-RSA-AES128-GCM-SHA256",
    tls.CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384: "DHE-RSA-AES256-GCM-SHA384",
    tls.CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256: "DHE-RSA-CHACHA20-POLY1305",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA: "ECDHE-RSA-NULL-SHA",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_RC4_128_SHA: "ECDHE-RSA-RC4-SHA",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: "ECDHE-RSA-DES-CBC3-SHA",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: "ECDHE-RSA-AES128-SHA",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: "ECDHE-RSA-AES256-SHA",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: "ECDHE-RSA-AES128-SHA256",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384: "ECDHE-RSA-AES256-SHA384",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: "ECDHE-RSA-AES128-GCM-SHA256",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: "ECDHE-RSA-AES256-GCM-SHA384",
    tls.CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: "ECDHE-RSA-CHACHA20-POLY1305",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA: "ECDHE-ECDSA-NULL-SHA",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA: "ECDHE-ECDSA-RC4-SHA",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA: "ECDHE-ECDSA-DES-CBC3-SHA",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: "ECDHE-ECDSA-AES128-SHA",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: "ECDHE-ECDSA-AES256-SHA",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: "ECDHE-ECDSA-AES128-SHA256",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: "ECDHE-ECDSA-AES256-SHA384",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM: "ECDHE-ECDSA-AES128-CCM",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM: "ECDHE-ECDSA-AES256-CCM",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8: "ECDHE-ECDSA-AES128-CCM8",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8: "ECDHE-ECDSA-AES256-CCM8",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: "ECDHE-ECDSA-AES128-GCM-SHA256",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: "ECDHE-ECDSA-AES256-GCM-SHA384",
    tls.CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: "ECDHE-ECDSA-CHACHA20-POLY1305",
    tls.CipherSuite.TLS_AES_128_GCM_SHA256: "TLS_AES_128_GCM_SHA256",
    tls.CipherSuite.TLS_AES_256_GCM_SHA384: "TLS_AES_256_GCM_SHA384",
    tls.CipherSuite.TLS_CHACHA20_POLY1305_SHA256: "TLS_CHACHA20_POLY1305_SHA256",
    tls.CipherSuite.TLS_AES_128_CCM_SHA256: "TLS_AES_128_CCM_SHA256",
    tls.CipherSuite.TLS_AES_128_CCM_8_SHA256: "TLS_AES_128_CCM_8_SHA256",
}

# ruff: enable[E501]


def _read_der_element_length(data: bytes, offset: int = 0) -> int:
    """Return total byte length (tag + length + value) of one DER element."""
    total = len(data)
    if offset >= total:
        raise ValueError("unexpected end of DER data while reading tag")

    tag = data[offset]
    if tag != 0x30:
        raise ValueError(f"expected DER SEQUENCE tag 0x30, got 0x{tag:02X}")

    pos = offset + 1
    if pos >= total:
        raise ValueError("truncated DER length field")

    first_len = data[pos]
    pos += 1

    # Short form
    if (first_len & 0x80) == 0:
        value_len = first_len
    # Long form
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0:
            raise ValueError("unexpected indefinite length encoding")
        if pos + num_octets > total:
            raise ValueError("truncated DER multi-byte length")

        value_len = bytes_to_int(data[pos : pos + num_octets])
        pos += num_octets

    element_end = pos + value_len
    if element_end > total:
        raise ValueError("truncated DER certificate payload")

    return element_end - offset


def _parse_name(name: x509.Name) -> tuple[tuple[tuple[str, str], ...], ...]:
    return tuple(
        tuple(
            (attribute.oid._name, attribute.value)
            for attribute in rdn
            if isinstance(attribute.value, str)
        )
        for rdn in name.rdns
    )


def _parse_general_names(
    general_names: Iterable[x509.GeneralName],
) -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    value: Any

    for general_name in general_names:
        if isinstance(general_name, x509.DNSName):
            name = "DNS"
            value = general_name.value

        elif isinstance(general_name, x509.IPAddress):
            name = "IP Address"
            if isinstance(general_name.value, IPv6Address):
                value = ":".join(
                    part.lstrip("0").upper() or "0"
                    for part in general_name.value.exploded.split(":")
                )
            else:
                value = str(general_name.value)

        elif isinstance(general_name, x509.RegisteredID):
            name = "Registered ID"
            value = general_name.value._name
            if value == "Unknown OID":
                value = general_name.value.dotted_string

        elif isinstance(general_name, x509.OtherName):
            name = "othername"
            value = "<unsupported>"

        elif isinstance(general_name, x509.DirectoryName):
            name = "DirName"
            value = _parse_name(general_name.value)

        elif isinstance(general_name, x509.UniformResourceIdentifier):
            name = "URI"
            value = general_name.value

        elif isinstance(general_name, x509.RFC822Name):
            name = "email"
            value = general_name.value

        else:
            continue

        out.append((name, value))

    return tuple(out)
