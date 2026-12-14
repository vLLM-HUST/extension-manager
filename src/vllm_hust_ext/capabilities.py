"""Fail-closed discovery of host-owned extension capabilities."""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from importlib import import_module

from packaging.version import InvalidVersion, Version

DECLARATION = "ECPA_EXPERIMENT_CAPABILITY_FILE"
PIN = "ECPA_EXPERIMENT_CAPABILITY_SHA256"
CAPABILITY_SCHEMA = "vllm.extension-capabilities/v1"


@dataclass(frozen=True, slots=True)
class HostCapabilities:
    host_api_version: str | None
    protocol_versions: dict[str, str]
    source: str
    evidence: tuple[str, ...] = ()


def _version(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        Version(value)
    except InvalidVersion:
        return None
    return value


def _v1_version(value: object) -> str | None:
    parsed = _version(value)
    return parsed if parsed is not None and Version(parsed).major == 1 else None


def _snapshot(value: object) -> HostCapabilities:
    source = "vllm.plugins.extension_capabilities"
    if not isinstance(value, Mapping):
        return HostCapabilities(
            None,
            {},
            source,
            ("host capability snapshot is not an object",),
        )
    expected = {"schema_version", "host_api_version", "protocols"}
    if set(value) != expected:
        return HostCapabilities(
            None,
            {},
            source,
            ("host capability snapshot has unknown or missing fields",),
        )
    if value["schema_version"] != CAPABILITY_SCHEMA:
        return HostCapabilities(
            None,
            {},
            source,
            (f"unsupported host capability schema {value['schema_version']!r}",),
        )
    host_api_version = _version(value["host_api_version"])
    protocols = value["protocols"]
    if host_api_version is None or not isinstance(protocols, Mapping):
        return HostCapabilities(
            None,
            {},
            source,
            ("host capability snapshot contains invalid versions",),
        )
    validated: dict[str, str] = {}
    for name, version in protocols.items():
        parsed = _version(version)
        if not isinstance(name, str) or not name.strip() or parsed is None:
            return HostCapabilities(
                None,
                {},
                source,
                ("host capability snapshot contains an invalid protocol entry",),
            )
        validated[name] = parsed
    return HostCapabilities(
        host_api_version,
        validated,
        source,
        (f"loaded {len(validated)} protocols from the host capability registry",),
    )


_validated: ContextVar[HostCapabilities | None] = ContextVar(
    "validated_experimental_capabilities", default=None
)


@contextmanager
def launch_capabilities() -> Iterator[None]:
    """Check the pinned installation once per synchronous run validation."""
    if DECLARATION not in os.environ and PIN not in os.environ:
        yield
        return
    from .capability_declaration import load_declaration

    token = _validated.set(load_declaration())
    try:
        yield
    finally:
        _validated.reset(token)


def detect_vllm_capabilities() -> HostCapabilities:
    """Prefer the host registry; use narrow legacy probes only when absent."""

    if DECLARATION in os.environ or PIN in os.environ:
        from .capability_declaration import load_declaration

        value = _validated.get() or load_declaration()
        return HostCapabilities(
            value.host_api_version,
            dict(value.protocol_versions),
            value.source,
            value.evidence,
        )
    try:
        module = import_module("vllm.plugins.extension_capabilities")
    except ModuleNotFoundError as error:
        absent_registry_names = {
            "vllm",
            "vllm.plugins",
            "vllm.plugins.extension_capabilities",
        }
        if error.name not in absent_registry_names:
            return HostCapabilities(
                None,
                {},
                "vllm.plugins.extension_capabilities",
                (f"host capability registry import failed: missing {error.name}",),
            )
        return _detect_legacy_vllm_capabilities()
    except Exception as error:
        # A present but broken registry is not a legacy host. In particular,
        # native dependencies can raise RuntimeError while importing; falling
        # back to unrelated probes would invent capability evidence.
        return HostCapabilities(
            None,
            {},
            "vllm.plugins.extension_capabilities",
            (f"host capability registry import failed: {type(error).__name__}",),
        )
    try:
        getter = module.get_extension_capabilities
        snapshot = getter()
    except Exception as error:
        return HostCapabilities(
            None,
            {},
            "vllm.plugins.extension_capabilities",
            (f"host capability registry failed closed: {type(error).__name__}",),
        )
    return _snapshot(snapshot)


def _detect_legacy_vllm_capabilities() -> HostCapabilities:
    """Compatibility probes for hosts predating the capability registry."""

    detected: dict[str, str] = {}
    probes: tuple[tuple[str, str, str], ...] = (
        (
            "vllm.v1.core.sched.preemption",
            "PREEMPTION_POLICY_API_VERSION",
            "vllm.preemption-policy",
        ),
        (
            "vllm.v1.core.sched.batch_admission",
            "BATCH_ADMISSION_POLICY_API_VERSION",
            "vllm.batch-admission-policy",
        ),
        (
            "vllm.plugins.request_processing",
            "REQUEST_PROCESSING_HOOK_API_VERSION",
            "vllm.request-processing-hook",
        ),
        (
            "vllm.v1.core.kv_materialization",
            "KV_MATERIALIZATION_RUNTIME_CONTROL_API_VERSION",
            "vllm.kv-materialization-runtime-control",
        ),
    )
    for module_name, attribute, protocol in probes:
        try:
            value = getattr(import_module(module_name), attribute)
        except Exception:
            # A broken optional legacy module does not establish its protocol
            # and must not make the entire inspect/check command crash.
            continue
        if parsed := _v1_version(value):
            detected[protocol] = parsed
    return HostCapabilities(
        None,
        detected,
        "legacy-module-probes",
        ("host capability registry is unavailable; used legacy module probes",),
    )
