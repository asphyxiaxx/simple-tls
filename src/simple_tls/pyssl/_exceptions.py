from __future__ import annotations

import ssl as _ssl

socket_error = OSError


class SSLError(_ssl.SSLError):
    pass


class SSLWantReadError(SSLError, _ssl.SSLWantReadError):
    pass


class SSLWantWriteError(SSLError, _ssl.SSLWantWriteError):
    pass


class SSLEOFError(SSLError, _ssl.SSLEOFError):
    pass


class SSLZeroReturnError(SSLError, _ssl.SSLZeroReturnError):
    pass


class SSLSyscallError(SSLError, _ssl.SSLSyscallError):
    pass


class SSLCertVerificationError(SSLError, _ssl.SSLCertVerificationError):
    verify_code: int
    verify_message: str


class SSLECHRejectedError(SSLError):
    retry_config: bytes = b""


CertificateError = SSLCertVerificationError
