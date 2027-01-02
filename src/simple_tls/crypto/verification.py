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
import ipaddress
import itertools
import os
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from os import PathLike
from pathlib import Path
from typing import TypeAlias, cast

from cryptography import x509
from cryptography.exceptions import InvalidSignature

StrOrBytesPath: TypeAlias = str | bytes | PathLike[str] | PathLike[bytes]
MaybeExtensionCallback: TypeAlias = Callable[
    ["Verifier", x509.Certificate, x509.Extension | None], None
]
PresentExtensionCallback: TypeAlias = Callable[
    ["Verifier", x509.Certificate, x509.Extension], None
]


class VerificationError(Exception):
    """
    Exception raised when error occurred while verify certificate.
    """

    def __init__(
        self, certificate: x509.Certificate, message: str | None = None
    ) -> None:
        if message is not None:
            super().__init__(message)
        else:
            super().__init__()
        self.certificate = certificate


class InvalidSignatureError(VerificationError): ...


class PolicyViolationError(VerificationError): ...


class CertificateNotYetValid(VerificationError): ...


class CertificateExpired(VerificationError): ...


class UntrustedRoot(VerificationError): ...


class StoreBuilder:
    def __init__(self) -> None:
        # trust map: subject -> tuple of certs with that subject
        self._trust_map: dict[x509.Name, frozenset[x509.Certificate]] = (
            defaultdict(frozenset)
        )

    def get_certificates(self) -> list[x509.Certificate]:
        return [cert for certs in self._trust_map.values() for cert in certs]

    def add_certificate(self, certificate: x509.Certificate) -> None:
        self._trust_map[certificate.subject] |= frozenset((certificate,))

    def load_locations(
        self,
        cafile: StrOrBytesPath | None = None,
        capath: StrOrBytesPath | None = None,
    ) -> None:
        if cafile is None and capath is None:
            raise TypeError("cafile and capath cannot be both omitted")

        certs: list[x509.Certificate] = []

        if cafile:
            with open(cafile, "rb") as fp:
                pem_data = fp.read()
            certs.extend(x509.load_pem_x509_certificates(pem_data))

        if capath:
            path = Path(os.fsdecode(capath))
            if path.is_dir():
                for file_path in path.iterdir():
                    if not file_path.is_file():
                        continue
                    try:
                        with open(file_path, "rb") as fp:
                            pem_data = fp.read()
                        certs.extend(x509.load_pem_x509_certificates(pem_data))
                    except Exception:
                        pass

        for cert in certs:
            self.add_certificate(cert)

    def build(self) -> Store:
        return Store(self._trust_map.copy())


class Store:
    def __init__(
        self, trust_map: dict[x509.Name, frozenset[x509.Certificate]]
    ) -> None:
        self._trust_map = trust_map

    def get(self, subject: x509.Name) -> frozenset[x509.Certificate]:
        return self._trust_map.get(subject, frozenset())


class Criticality(enum.Enum):
    CRITICAL = enum.auto()
    AGNOSTIC = enum.auto()
    NON_CRITICAL = enum.auto()


class ExtensionPolicy:
    def __init__(self, *, _rules: _RulesByOIDType | None = None) -> None:
        if _rules is None:
            _rules = {}
        self._rules: _RulesByOIDType = _rules

    @classmethod
    def defaults_ca(cls) -> ExtensionPolicy:
        return (
            cls()
            .may_be_present(
                x509.OID_KEY_USAGE,
                Criticality.AGNOSTIC,
                validator=verify_ca_key_usage,
            )
            .require_present(
                x509.OID_BASIC_CONSTRAINTS,
                Criticality.CRITICAL,
            )
            .may_be_present(
                x509.OID_NAME_CONSTRAINTS,
                Criticality.CRITICAL,
            )
            .may_be_present(
                x509.OID_SUBJECT_KEY_IDENTIFIER,
                Criticality.NON_CRITICAL,
            )
            .may_be_present(
                x509.OID_AUTHORITY_KEY_IDENTIFIER,
                Criticality.NON_CRITICAL,
            )
        )

    @classmethod
    def defaults_ee(cls) -> ExtensionPolicy:
        return (
            cls()
            .may_be_present(
                x509.OID_BASIC_CONSTRAINTS,
                Criticality.AGNOSTIC,
            )
            .may_be_present(
                x509.OID_SUBJECT_ALTERNATIVE_NAME,
                Criticality.AGNOSTIC,
            )
            .may_be_present(
                x509.OID_EXTENDED_KEY_USAGE,
                Criticality.AGNOSTIC,
            )
            .may_be_present(
                x509.OID_KEY_USAGE,
                Criticality.AGNOSTIC,
            )
            .may_be_present(
                x509.OID_AUTHORITY_KEY_IDENTIFIER,
                Criticality.NON_CRITICAL,
            )
        )

    def _clone(self, rules: _RulesByOIDType) -> ExtensionPolicy:
        return ExtensionPolicy(_rules=(rules))

    def _with_rule(
        self,
        extension_oid: x509.ObjectIdentifier,
        *,
        presence: _Presence,
        criticality: Criticality | None,
        validator: MaybeExtensionCallback | PresentExtensionCallback | None,
    ) -> ExtensionPolicy:
        if not isinstance(extension_oid, x509.ObjectIdentifier):
            raise TypeError("extension_oid must be ObjectIdentifier object")
        if criticality is not None:
            if not isinstance(criticality, Criticality):
                raise TypeError("criticality must be Criticality enum")
        if validator is not None and not callable(validator):
            raise TypeError("validator must be callable")

        updated_rules = self._rules.copy()
        updated_rules[extension_oid] = _ExtensionRule(
            oid=extension_oid,
            presence=presence,
            criticality=criticality,
            validator=validator,
        )
        return ExtensionPolicy(_rules=updated_rules)

    def may_be_present(
        self,
        extension_oid: x509.ObjectIdentifier,
        criticality: Criticality,
        validator: MaybeExtensionCallback | None = None,
    ) -> ExtensionPolicy:
        return self._with_rule(
            extension_oid,
            presence=_Presence.MAY_BE_PRESENT,
            criticality=criticality,
            validator=validator,
        )

    def require_present(
        self,
        extension_oid: x509.ObjectIdentifier,
        criticality: Criticality,
        validator: PresentExtensionCallback | None = None,
    ) -> ExtensionPolicy:
        return self._with_rule(
            extension_oid,
            presence=_Presence.REQUIRE_PRESENT,
            criticality=criticality,
            validator=validator,
        )

    def require_not_present(
        self, extension_oid: x509.ObjectIdentifier
    ) -> ExtensionPolicy:
        return self._with_rule(
            extension_oid,
            presence=_Presence.REQUIRE_NOT_PRESENT,
            criticality=None,
            validator=None,
        )

    def permits(
        self, verifier: Verifier, certificate: x509.Certificate
    ) -> None:
        exts = certificate.extensions
        exts_by_oid = {ext.oid: ext for ext in exts}

        for oid, rule in self._rules.items():
            ext = cast(x509.Extension, exts_by_oid.get(oid))

            if rule.presence is _Presence.REQUIRE_NOT_PRESENT:
                if ext is not None:
                    raise PolicyViolationError(
                        certificate,
                        f"extension '{oid}' must not be present in "
                        f"{certificate}",
                    )
                continue

            if ext is None:
                if rule.presence is _Presence.REQUIRE_PRESENT:
                    raise PolicyViolationError(
                        certificate,
                        f"extension '{oid}' required not found in "
                        f"{certificate}",
                    )
                if rule.validator is not None:
                    rule.validator(verifier, certificate, None)  # type: ignore
                continue

            criticality = cast(Criticality, rule.criticality)

            if criticality is Criticality.CRITICAL and not ext.critical:
                raise PolicyViolationError(
                    certificate,
                    f"extension '{oid.dotted_string}' must be critical",
                )
            if criticality is Criticality.NON_CRITICAL and ext.critical:
                raise PolicyViolationError(
                    certificate,
                    f"extension '{oid.dotted_string}' must not be critical",
                )

            if rule.validator is not None:
                rule.validator(verifier, certificate, ext)

        if any(e for e in exts if e.critical and e.oid not in self._rules):
            raise PolicyViolationError(
                certificate,
                f"unsupported critical extension '{ext.oid}' in {certificate}",
            )

    @staticmethod
    def _check_criticality(
        certificate: x509.Certificate,
        ext: x509.Extension[x509.ExtensionType],
        expected: Criticality | None,
    ) -> None:
        if expected is None:
            return
        if expected is Criticality.CRITICAL and not ext.critical:
            raise PolicyViolationError(
                certificate,
                f"Extension '{ext.oid.dotted_string}' must be critical",
            )
        if expected is Criticality.NON_CRITICAL and ext.critical:
            raise PolicyViolationError(
                certificate,
                f"Extension '{ext.oid.dotted_string}' must not be critical",
            )


@dataclass(frozen=True)
class NameChain:
    subject: x509.Name
    names: tuple[x509.GeneralName, ...]
    child: NameChain | None = None

    @classmethod
    def for_leaf(cls, certificate: x509.Certificate) -> NameChain:
        return NameChain(certificate.subject, _get_names(certificate))

    def push_issuer(self, issuer: x509.Certificate) -> NameChain:
        if not _is_self_issued(issuer):
            names = _get_names(issuer)
        else:
            names = ()
        return NameChain(issuer.subject, names, self)

    def evaluate_constraints(
        self,
        certificate: x509.Certificate,
        extension: x509.Extension[x509.NameConstraints],
        budget: VerificationBudget,
    ) -> None:
        constraints = extension.value

        excluded: dict[type, list[x509.GeneralName]] = defaultdict(list)
        if constraints.excluded_subtrees is not None:
            for subtree in constraints.excluded_subtrees:
                excluded[type(subtree)].append(subtree)

        permitted: dict[type, list[x509.GeneralName]] = defaultdict(list)
        if constraints.permitted_subtrees is not None:
            for subtree in constraints.permitted_subtrees:
                permitted[type(subtree)].append(subtree)

        node: NameChain | None = self
        while node is not None:
            # Excluded subtrees (any match rejects)
            for name in node.names:
                for subtree in excluded.get(type(name), ()):
                    budget.consume_constraint(certificate)
                    if self._general_name_matches(name, subtree):
                        raise PolicyViolationError(
                            certificate,
                            f"name constraint violation: "
                            f"{_fmt_general_name(name)} on "
                            f"{node.subject.rfc4514_string()!r} matches "
                            f"excluded subtree from CA "
                            f"{certificate.subject.rfc4514_string()!r}",
                        )

            # Permitted subtrees (every applicable name must match >= 1)
            for name in node.names:
                allowed = permitted.get(type(name))
                if not allowed:
                    continue
                budget.consume_constraint(certificate)
                if not any(
                    self._general_name_matches(name, subtree)
                    for subtree in allowed
                ):
                    raise PolicyViolationError(
                        certificate,
                        f"name constraint violation: "
                        f"{_fmt_general_name(name)} on "
                        f"{node.subject.rfc4514_string()!r} not in permitted "
                        f"subtrees [{_fmt_subtrees(allowed)}] from CA "
                        f"{certificate.subject.rfc4514_string()!r}",
                    )

            node = node.child

    def _general_name_matches(
        self,
        name: x509.GeneralName,
        constraint: x509.GeneralName,
    ) -> bool:
        if type(constraint) is not type(name):
            return False

        if isinstance(constraint, x509.DNSName):
            host = cast(x509.DNSName, name).value.lower().rstrip(".")
            domain = constraint.value.lower().rstrip(".")
            if domain.startswith("."):
                domain = domain[1:]
            return host == domain or host.endswith("." + domain)

        if isinstance(constraint, x509.RFC822Name):
            addr = cast(x509.RFC822Name, name).value.lower()
            target = constraint.value.lower()
            if "@" in target:
                return addr == target
            if target.startswith("."):
                return addr.endswith(target)
            return addr.endswith("@" + target) or addr.endswith("." + target)

        if isinstance(constraint, x509.IPAddress):
            val = name.value
            sub = constraint.value
            if isinstance(sub, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                if isinstance(
                    val, (ipaddress.IPv4Address, ipaddress.IPv6Address)
                ):
                    return val.version == sub.version and val in sub
                return val == sub
            return val == sub

        if isinstance(constraint, x509.DirectoryName):
            return _dn_within_subtree(name.value, constraint.value)

        return name.value == constraint.value


@dataclass
class VerificationBudget:
    signatures_remaining: int = 64
    constraint_checks_remaining: int = 256

    def consume_signature(self, certificate: x509.Certificate) -> None:
        if self.signatures_remaining <= 0:
            raise PolicyViolationError(
                certificate, "signature verification budget exceeded"
            )
        self.signatures_remaining -= 1

    def consume_constraint(self, certificate: x509.Certificate) -> None:
        if self.constraint_checks_remaining <= 0:
            raise PolicyViolationError(
                certificate, "name constraint budget exceeded"
            )
        self.constraint_checks_remaining -= 1


class Verifier:
    def __init__(
        self,
        store: Store,
        validation_time: datetime | None = None,
        max_chain_depth: int = 8,
        allow_partial_chain: bool = False,
        ee_policy: ExtensionPolicy | None = None,
        ca_policy: ExtensionPolicy | None = None,
    ) -> None:
        if max_chain_depth <= 0:
            raise ValueError("max_chain_depth must be larger then 0")
        if validation_time is None:
            validation_time = datetime.now(timezone.utc)
        if ee_policy is None:
            ee_policy = ExtensionPolicy.defaults_ee()
        if ca_policy is None:
            ca_policy = ExtensionPolicy.defaults_ca()

        self._store = store
        self._validation_time = validation_time
        self._allow_partial_chain = allow_partial_chain
        self._max_chain_depth = max_chain_depth
        self._ee_policy = ee_policy
        self._ca_policy = ca_policy

    @property
    def validation_time(self) -> datetime:
        return self._validation_time

    @property
    def max_chain_depth(self) -> int:
        return self._max_chain_depth

    @property
    def store(self) -> Store:
        return self._store

    @property
    def allow_partial_chain(self) -> bool:
        return self._allow_partial_chain

    def verify(
        self,
        leaf: x509.Certificate,
        intermediates: Iterable[x509.Certificate],
        *,
        budget: VerificationBudget | None = None,
    ) -> list[x509.Certificate]:
        """
        Verify chain top-down with short-circuiting across candidate paths.

        :raises VerificationError: on verification failure.
        """

        self._ee_policy.permits(self, leaf)

        candidates: dict[x509.Name, list[x509.Certificate]] = defaultdict(list)
        for c in intermediates:
            candidates[c.subject].append(c)

        if budget is None:
            budget = VerificationBudget()

        chain = self._build_chain(
            certificate=leaf,
            current_depth=0,
            candidates=candidates,
            budget=budget,
            name_chain=NameChain.for_leaf(leaf),
        )
        chain.reverse()
        return chain

    # Internal

    def _build_chain(
        self,
        certificate: x509.Certificate,
        current_depth: int,
        candidates: dict[x509.Name, list[x509.Certificate]],
        budget: VerificationBudget,
        name_chain: NameChain,
    ) -> list[x509.Certificate]:
        if certificate.version != x509.Version.v3:
            raise PolicyViolationError(
                certificate,
                f"unsupported X.509 version: {certificate.version.name}",
            )

        # Verify validity
        not_before = certificate.not_valid_before_utc
        not_after = certificate.not_valid_after_utc
        delta = timedelta(seconds=300)
        now = self.validation_time

        if now + delta < not_before:
            raise CertificateNotYetValid(
                certificate,
                f"certificate not yet valid before {not_before.isoformat()}",
            )
        if now - delta > not_after:
            raise CertificateExpired(
                certificate,
                f"certificate expired at {not_after.isoformat()}",
            )

        # Verify name constraints
        try:
            nc_ext = certificate.extensions.get_extension_for_class(
                x509.NameConstraints
            )
        except x509.ExtensionNotFound:
            pass
        else:
            name_chain.evaluate_constraints(certificate, nc_ext, budget)

        if any(
            certificate == anchor
            and (_is_self_issued(certificate) or self.allow_partial_chain)
            for anchor in self.store.get(certificate.subject)
        ):
            return [certificate]

        if current_depth >= self.max_chain_depth:
            raise PolicyViolationError(
                certificate, "chain construction exceeded max depth"
            )

        last_err: VerificationError | None = None
        possible_issuers = itertools.chain(
            candidates.get(certificate.issuer, ()),
            self.store.get(certificate.issuer),
        )

        for issuer in possible_issuers:
            # avoid immediate loop (same cert)
            if issuer == certificate:
                continue

            # optional AKI/SKI filter
            if not _aki_ski_compatible(issuer, certificate):
                continue

            # validate signature
            budget.consume_signature(certificate)
            try:
                certificate.verify_directly_issued_by(issuer)
            except InvalidSignature:
                last_err = InvalidSignatureError(
                    certificate,
                    f"signature validation failed against issuer "
                    f"{issuer.subject.rfc4514_string()}",
                )
                continue

            try:
                self._verify_issuer(issuer, certificate, current_depth)
                self._ca_policy.permits(self, issuer)

                chain = self._build_chain(
                    certificate=issuer,
                    current_depth=current_depth + 1,
                    candidates=candidates,
                    budget=budget,
                    name_chain=name_chain.push_issuer(issuer),
                )
            except VerificationError as err:
                last_err = err
                continue

            chain.append(certificate)
            return chain

        if last_err is not None:
            raise last_err
        raise UntrustedRoot(certificate, "no trusted certification path found")

    def _verify_issuer(
        self,
        issuer: x509.Certificate,
        certificate: x509.Certificate,
        current_depth: int,
    ) -> None:
        # Issuer must have BasicConstraints with ca=True
        try:
            issuer_bc = issuer.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
        except x509.ExtensionNotFound:
            raise PolicyViolationError(
                issuer,
                "issuer certificate missing basic constraint extension",
            ) from None

        if not issuer_bc.ca:
            raise PolicyViolationError(
                issuer, "issuer certificate is not CA certificate"
            )

        # Check issuer's path_length against CAs below it in the chain
        if (
            issuer_bc.path_length is not None
            and current_depth > issuer_bc.path_length
        ):
            raise PolicyViolationError(
                certificate,
                f"certificate violated path len constraint "
                f"[{current_depth} > {issuer_bc.path_length}]",
            )


# Default extension policy implementations


def verify_ca_key_usage(
    verifier: Verifier,
    certificate: x509.Certificate,
    extension: x509.Extension[x509.KeyUsage] | None,
) -> None:
    if extension is None:
        return

    key_usage = extension.value
    if not key_usage.key_cert_sign:
        err_str = (
            "issuer certificate not allowed to sign certificates"
            " as it's key usage extension missing key_cert_sign"
        )
        raise PolicyViolationError(certificate, err_str)


# Internals


class _Presence(enum.Enum):
    MAY_BE_PRESENT = enum.auto()
    REQUIRE_PRESENT = enum.auto()
    REQUIRE_NOT_PRESENT = enum.auto()


@dataclass(frozen=True)
class _ExtensionRule:
    oid: x509.ObjectIdentifier
    presence: _Presence
    criticality: Criticality | None = None
    validator: MaybeExtensionCallback | PresentExtensionCallback | None = None


_RulesByOIDType = dict[x509.ObjectIdentifier, _ExtensionRule]


def _fmt_general_name(name: x509.GeneralName) -> str:
    if isinstance(name, x509.DirectoryName):
        return f"DirectoryName({name.value.rfc4514_string()})"
    value = getattr(name, "value", name)
    return f"{type(name).__name__}({value!s})"


def _fmt_subtrees(subtrees: Iterable[x509.GeneralName]) -> str:
    return ", ".join(_fmt_general_name(s) for s in subtrees)


def _get_names(certificate: x509.Certificate) -> tuple[x509.GeneralName, ...]:
    try:
        san_ext = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
    except x509.ExtensionNotFound:
        return ()
    return tuple(san_ext.value)


def _is_self_issued(certificate: x509.Certificate) -> bool:
    """
    Check if the certificate is self-issued (subject == issuer).
    RFC 5280 section 4.2.1.9
    """
    return certificate.subject == certificate.issuer


def _dn_within_subtree(subject: x509.Name, base: x509.Name) -> bool:
    if len(subject.rdns) < len(base.rdns):
        return False
    return subject.rdns[: len(base.rdns)] == base.rdns


def _aki_ski_compatible(
    issuer: x509.Certificate, certificate: x509.Certificate
) -> bool:
    try:
        aki = certificate.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
    except x509.ExtensionNotFound:
        aki = None

    try:
        ski = issuer.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value
    except x509.ExtensionNotFound:
        ski = None

    if aki is not None and ski is not None:
        return aki.key_identifier == ski.key_identifier
    return True
