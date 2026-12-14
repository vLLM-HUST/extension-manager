"""Built-in and third-party host-provider discovery."""

from __future__ import annotations

from importlib.metadata import EntryPoint, entry_points
from typing import cast

from vllm_hust_ext.discovery import current_entry_points
from vllm_hust_ext.providers.base import HostProvider
from vllm_hust_ext.providers.vllm import VllmProvider

ENTRY_POINT_GROUP = "vllm_hust_ext.providers"
_BUILTINS = ("vllm", "mooncake", "production-stack", "stateaxis")


def _builtin_provider(name: str) -> HostProvider:
    # Keep unrelated providers (and their HTTP/TLS stacks) out of a vLLM run.
    if name == "vllm":
        return VllmProvider()
    if name == "mooncake":
        from .mooncake import MooncakeProvider

        return MooncakeProvider()
    if name == "production-stack":
        from .production_stack import ProductionStackProvider

        return ProductionStackProvider()
    if name == "stateaxis":
        from .stateaxis import StateAxisProvider

        return StateAxisProvider()
    raise ValueError(f"unknown host provider: {name}")


def _load_external_provider(entry_point: EntryPoint) -> HostProvider:
    name = entry_point.name
    try:
        provider = cast(HostProvider, entry_point.load()())
    except Exception as error:
        raise ValueError(
            f"host provider {name!r} failed to load: {type(error).__name__}: {error}"
        ) from error
    if provider.name != name:
        raise ValueError(f"provider entry point {name!r} returned {provider.name!r}")
    return provider


def providers(*, include_external: bool = True) -> dict[str, HostProvider]:
    result = {name: _builtin_provider(name) for name in _BUILTINS}
    if include_external:
        for entry_point in entry_points(group=ENTRY_POINT_GROUP):
            if entry_point.name in result:
                raise ValueError(f"duplicate host provider: {entry_point.name}")
            provider = _load_external_provider(entry_point)
            result[provider.name] = provider
    return result


def provider_for(name: str, *, include_external: bool = True) -> HostProvider:
    if not include_external:
        return _builtin_provider(name)

    snapshot = current_entry_points()
    candidates = (
        entry_points(group=ENTRY_POINT_GROUP)
        if snapshot is None
        else (entry for entry in snapshot if entry.group == ENTRY_POINT_GROUP)
    )
    matches = tuple(entry for entry in candidates if entry.name == name)
    if name in _BUILTINS:
        if matches:
            raise ValueError(f"duplicate host provider: {name}")
        return _builtin_provider(name)
    if len(matches) > 1:
        raise ValueError(f"duplicate host provider: {name}")
    if not matches:
        raise ValueError(f"unknown host provider: {name}")
    return _load_external_provider(matches[0])
