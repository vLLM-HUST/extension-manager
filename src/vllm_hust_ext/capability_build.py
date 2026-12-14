"""Produce and bind a detached Host wheel declaration without importing vllm.

Opt-in experiment for one reviewed Host revision. A new source layout or
dynamic getter requires another review, never fallback to guessed versions.
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import sys
import zipfile
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from .capabilities import DECLARATION, PIN, _snapshot
from .capability_declaration import (
    SCHEMA,
    _encode,
    _installation,
    _require,
    _sha,
    _verify_wheel,
)

BUILD_SCHEMA = "h4-experimental-wheel-capabilities/v1"
REVISION = "f67ad57c854940a90ddfa82a4a984bb6ce2ff923"
REGISTRY_PATH = "vllm/plugins/extension_capabilities.py"
_OFFLOAD = "vllm/distributed/kv_transfer/kv_connector/v1/offloading/"
# Only these reviewed modules have static registry semantics. These are byte
# identities, not a second table of capabilities or protocol versions.
_CORRELATED = _OFFLOAD + "correlated_observability.py"
_OBSERVER = _OFFLOAD + "observability.py"
_EVENTS = "vllm/v1/events.py"
SOURCES = {
    REGISTRY_PATH: "c14e4acc4960080c78ad5c24a87fccd4514fbd0f220ecf72df9cb403c275f7cc",
    _CORRELATED: "9382b03fc7a94811c0fd48376a40f4aad779ce5c9513fc0857bf5f9eb387eff9",
    _OBSERVER: "8e3e72c7fe127a1b190eb641250f1b227886fd69dc66efd4da47076956af42d8",
    _EVENTS: "7d7041ac9546840d6736c271468ae9d03aaf2df1e6b3ffec2171559d294d68db",
}


def _assignment(module: ast.Module, name: str) -> ast.expr:
    values: list[ast.expr] = []
    target: ast.expr
    for node in module.body:
        if isinstance(node, ast.AnnAssign) and node.value is not None:
            target = node.target
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
        else:
            continue
        if (
            isinstance(target, ast.Name)
            and target.id == name
            and node.value is not None
        ):
            values.append(node.value)
    if len(values) != 1:
        raise ValueError(f"expected one static assignment for {name}")
    return values[0]


def _value(node: ast.expr, names: dict[str, Any]) -> Any:
    # Interpret only dictionary, string and previously resolved references.
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id]
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Dict):
        result: dict[str, Any] = {}
        for key, value in zip(node.keys, node.values, strict=True):
            if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                raise ValueError("expected literal registry keys")
            _require(key.value not in result, "duplicate registry key")
            result[key.value] = _value(value, names)
        return result
    raise ValueError("dynamic or unknown registry expression")


def _registry(modules: dict[str, ast.Module]) -> dict[str, Any]:
    root = modules[REGISTRY_PATH]
    names: dict[str, Any] = {}
    for stmt in root.body:
        if not isinstance(stmt, ast.ImportFrom) or not stmt.module:
            continue
        if not stmt.module.startswith("vllm."):
            continue
        path = stmt.module.replace(".", "/") + ".py"
        _require(path in modules and not stmt.level, "unknown Host import")
        for alias in stmt.names:
            names[alias.asname or alias.name] = _value(
                _assignment(modules[path], alias.name), {}
            )
    for key in ("EXTENSION_CAPABILITIES_SCHEMA", "HOST_EXTENSION_API_VERSION"):
        names[key] = _value(_assignment(root, key), {})
    table = _assignment(root, "_PROTOCOLS")
    if not (
        isinstance(table, ast.Call)
        and isinstance(table.func, ast.Name)
        and table.func.id == "MappingProxyType"
        and len(table.args) == 1
        and not table.keywords
    ):
        raise ValueError("unexpected protocol table")
    names["_PROTOCOLS"] = _value(table.args[0], names)
    getters = [
        f
        for f in root.body
        if isinstance(f, ast.FunctionDef) and f.name == "get_extension_capabilities"
    ]
    _require(len(getters) == 1, "missing or repeated Host getter")
    body = getters[0].body
    if ast.get_docstring(getters[0]) is not None:
        body = body[1:]
    if len(body) != 1 or not isinstance(body[0], ast.Return) or body[0].value is None:
        raise ValueError("expected a static Host getter")
    registry = _value(body[0].value, names)
    if not isinstance(registry, dict) or _snapshot(registry).host_api_version is None:
        raise ValueError("invalid Host registry")
    return registry


def build(raw: bytes, digest: str, revision: str) -> bytes:
    """Run directly after wheel creation. The original wheel stays untouched."""
    _require(revision == REVISION, "unreviewed Host revision")
    _require(_sha(raw) == digest, "wheel digest")
    with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
        paths = wheel.namelist()
        _require(len(set(paths)) == len(paths), "duplicate wheel member")
        info = [p for p in paths if p.endswith(".dist-info/METADATA")]
        _require(len(info) == 1 and "vllm/__init__.py" in paths, "Host layout")
        metadata = BytesParser().parsebytes(wheel.read(info[0]))
        version = str(metadata["Version"])
        tag = re.search(r"[.+]g([0-9a-f]{7,40})(?:[.]|$)", version)
        _require(
            metadata.get_all("Name") == ["vllm"]
            and metadata.get_all("Version") == [version]
            and tag is not None
            and revision.startswith(tag.group(1)),
            "Host distribution identity",
        )
        modules = {}
        for path, expected in SOURCES.items():
            _require(path in paths, f"missing registry source {path}")
            source = wheel.read(path)
            _require(_sha(source) == expected, f"unreviewed registry source {path}")
            modules[path] = ast.parse(source, filename=path)
    return (
        _encode(
            dict(
                schema=BUILD_SCHEMA,
                host_revision=revision,
                wheel_sha256=digest,
                distribution_version=version,
                sources=SOURCES,
                registry=_registry(modules),
            )
        )
        + b"\n"
    )


def bind(raw: bytes, digest: str, revision: str, artifact: bytes, pin: str) -> bytes:
    """Bind to this interpreter and installation, preserving the v1 consumer."""
    _require(
        DECLARATION not in os.environ and PIN not in os.environ,
        "unset experiment variables before binding",
    )
    _require("vllm" not in sys.modules, "use a fresh interpreter")
    _require(_sha(artifact) == pin, "build declaration digest")
    # Re-derive four small files even if a mismatched artifact was re-pinned.
    _require(build(raw, digest, revision) == artifact, "build declaration mismatch")
    document = json.loads(artifact)
    identity, payload = _installation()
    _require(
        identity["distribution_version"] == document["distribution_version"],
        "installed version mismatch",
    )
    _verify_wheel(raw, payload)
    return (
        _encode(
            dict(
                schema=SCHEMA,
                installation=identity,
                host_revision=revision,
                wheel_sha256=digest,
                registry=document["registry"],
            )
        )
        + b"\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    stages = parser.add_subparsers(dest="stage", required=True)
    for name in ("build", "bind"):
        stage = stages.add_parser(name)
        stage.add_argument("output", type=Path)
        stage.add_argument("--host-wheel", type=Path, required=True)
        stage.add_argument("--wheel-sha256", required=True)
        stage.add_argument("--host-revision", required=True)
        if name == "bind":
            stage.add_argument("--artifact", type=Path, required=True)
            stage.add_argument("--artifact-sha256", required=True)
    args = parser.parse_args()
    raw = args.host_wheel.read_bytes()
    if args.stage == "build":
        result = build(raw, args.wheel_sha256, args.host_revision)
    else:
        result = bind(
            raw,
            args.wheel_sha256,
            args.host_revision,
            args.artifact.read_bytes(),
            args.artifact_sha256,
        )
    with args.output.open("xb") as stream:
        stream.write(result)
    print(_sha(result))


if __name__ == "__main__":
    main()
