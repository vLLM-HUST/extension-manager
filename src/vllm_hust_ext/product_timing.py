"""Opt-in Linux product timing. No import of the Host until its normal load."""

from __future__ import annotations

import functools
import importlib.machinery
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from .runtime_phase_handoff import process_identity

TRACE = "ECPA_H4_PRODUCT_TRACE"


class ProductTiming:
    def __init__(self, enabled: bool = True) -> None:
        self.directory = os.getenv(TRACE) if enabled else None
        self.phase = ""
        self.start = 0

    def begin(self, phase: str) -> None:
        if self.directory:
            self.finish()
            self.phase = phase
            self.start = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)

    def finish(self, error: BaseException | None = None) -> None:
        if not self.directory or not self.phase:
            return
        end = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
        phase, self.phase = self.phase, ""
        kernel = process_identity(os.getpid())
        row = {
            "clock": "CLOCK_MONOTONIC_RAW",
            "kernel": kernel,
            "phase": phase,
            "start_ns": self.start,
            "end_ns": end,
            "duration_ns": end - self.start,
            "error": type(error).__name__ if error is not None else None,
            "launch_id": os.getenv("VLLM_ECPA_LAUNCH_ID"),
        }
        path = Path(self.directory) / f"{kernel['pid']}-{kernel['start_ticks']}.jsonl"
        with path.open("a", encoding="utf8") as stream:
            stream.write(json.dumps(row, sort_keys=True) + "\n")


def timed_loader(plugins: Any, load: Any) -> Any:
    """Measure actual first general plugin loading, including fork reinitialization."""

    @functools.wraps(load)
    def invoke(*args: Any, **kwargs: Any) -> Any:
        if plugins.plugins_loaded and plugins._plugins_loaded_pid == os.getpid():
            return load(*args, **kwargs)
        timing = ProductTiming()
        timing.begin("worker_loading")
        try:
            result = load(*args, **kwargs)
        except BaseException as exc:
            timing.finish(exc)
            raise
        timing.finish()
        return result

    return invoke


class _PluginLoader(importlib.machinery.SourceFileLoader):
    def exec_module(self, module: Any) -> None:
        super().exec_module(module)
        module.load_general_plugins = timed_loader(module, module.load_general_plugins)


class _HostFinder:
    @staticmethod
    def find_spec(fullname: str, path: Any, target: Any = None) -> Any:
        if fullname != "vllm.plugins":
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path, target)
        if spec and isinstance(spec.loader, importlib.machinery.SourceFileLoader):
            spec.loader = _PluginLoader(fullname, spec.loader.path)
            return spec
        return None


def install() -> None:
    """Installed by the frozen interpreter .pth in all three arms, including spawn."""
    if os.getenv(TRACE) and _HostFinder not in sys.meta_path:
        sys.meta_path.insert(0, _HostFinder)
