"""Discover installed Bundles without importing their implementations."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from importlib.metadata import (
    Distribution,
    EntryPoint,
    PackagePath,
    PathDistribution,
    entry_points,
)
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlparse

from vllm_hust_ext.manifest import BundleManifest, ManifestError, load_manifest

ENTRY_POINT_GROUP = "vllm_hust.extension_bundles"
MANIFEST_FILENAMES = (
    "vllm-hust-extension-v0.3.json",
    "vllm-hust-extension-v0.2.json",
    "vllm-hust-extension-v1.json",
    "extension-bundle-v1.json",
)
_MODULE_PATH = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")


class DiscoveryError(ValueError):
    """Installed Bundle metadata is invalid or ambiguous."""


@dataclass(frozen=True, slots=True)
class InstalledBundle:
    bundle_id: str
    distribution_name: str
    distribution_version: str
    manifest_path: Path
    manifest: BundleManifest
    entry_points: tuple[EntryPoint, ...]


@dataclass(frozen=True, slots=True)
class DiscoveryDiagnostic:
    """One installed registration that could not be admitted as a Bundle."""

    bundle_id: str
    error: str


def _flatten_entry_points(value: object) -> tuple[EntryPoint, ...]:
    """Normalize importlib.metadata results across Python 3.10 and 3.12+."""

    values = getattr(value, "values", None)
    if callable(values):
        return tuple(entry_point for group in values() for entry_point in group)
    return tuple(value)  # type: ignore[arg-type]


_launch_entries: ContextVar[tuple[EntryPoint, ...] | None] = ContextVar(
    "launch_entries", default=None
)


@contextmanager
def launch_entry_points(*, enabled: bool) -> Iterator[None]:
    """One coherent installed metadata snapshot for this launch only."""
    token = _launch_entries.set(
        _flatten_entry_points(entry_points()) if enabled else None
    )
    try:
        yield
    finally:
        _launch_entries.reset(token)


def current_entry_points() -> tuple[EntryPoint, ...] | None:
    return _launch_entries.get()


# Only take the first Name header when it is an ordinary, unfolded ASCII
# field in standard wheel metadata. Do not infer identity from the directory
# name: unrelated distributions can share a name or register collisions.
_WHEEL_NAME = re.compile(
    r"\A(?:Metadata-Version: [0-9]+\.[0-9]+\r?\n)?"
    r"Name: ([A-Za-z0-9._-]+)\r?\n(?![ \t])"
)


def _distribution_name(dist: Distribution) -> str:
    if type(dist) is PathDistribution:
        raw = dist.read_text("METADATA")
        if raw and (match := _WHEEL_NAME.match(raw)):
            return match[1]
    return dist.metadata["Name"]


def _index_by_distribution(
    entries: Sequence[EntryPoint],
) -> dict[str, list[EntryPoint]]:
    # Distinct distributions can publish the same name. Preserve ordering
    # and every registration, including collisions. Never cache across runs.
    names: dict[int, str] = {}
    index: dict[str, list[EntryPoint]] = {}
    for item in entries:
        dist = item.dist
        if dist is None:
            continue
        key = id(dist)
        if key not in names:
            names[key] = _distribution_name(dist)
        if item.group != ENTRY_POINT_GROUP:
            index.setdefault(names[key], []).append(item)
    return index


def _manifest_path(
    entry_point: EntryPoint,
    snapshot: Sequence[PackagePath] | None = None,
) -> Path:
    if not _MODULE_PATH.fullmatch(entry_point.value):
        raise DiscoveryError(
            f"{entry_point.name!r} must register a static module directory"
        )
    distribution = entry_point.dist
    if distribution is None:
        raise DiscoveryError(f"{entry_point.name!r} has no distribution metadata")
    relative = tuple(
        PurePosixPath(*entry_point.value.split("."), filename)
        for filename in MANIFEST_FILENAMES
    )
    files = snapshot if snapshot is not None else distribution.files or ()
    matches = [
        Path(str(distribution.locate_file(file)))
        for file in files
        if (file if isinstance(file, PurePosixPath) else PurePosixPath(str(file)))
        in relative
    ]
    if not matches:
        direct_url_text = distribution.read_text("direct_url.json")
        if direct_url_text:
            try:
                direct_url = json.loads(direct_url_text)
            except json.JSONDecodeError as error:
                raise DiscoveryError("editable direct_url.json is invalid") from error
            parsed = urlparse(direct_url.get("url", ""))
            if (
                direct_url.get("dir_info", {}).get("editable") is True
                and parsed.scheme == "file"
                and parsed.netloc in ("", "localhost")
            ):
                path = unquote(parsed.path)
                if os.name == "nt" and re.match(r"^/[A-Za-z]:", path):
                    path = path[1:]
                root = Path(path)
                matches = [
                    candidate
                    for source_root in (root, root / "src")
                    for path in relative
                    if (candidate := source_root / path).is_file()
                ]
    if len(matches) != 1:
        raise DiscoveryError(
            f"{entry_point.name!r} must contain exactly one Bundle v1 manifest"
        )
    return matches[0]


def _is_editable(entry_point: EntryPoint) -> bool:
    if entry_point.dist is None:
        return False
    direct_url_text = entry_point.dist.read_text("direct_url.json")
    if not direct_url_text:
        return False
    try:
        direct_url = json.loads(direct_url_text)
    except json.JSONDecodeError as error:
        raise DiscoveryError("editable direct_url.json is invalid") from error
    return direct_url.get("dir_info", {}).get("editable") is True


def _entry_point_target_is_packaged(
    entry_point: EntryPoint,
    snapshot: Sequence[PackagePath] | None = None,
) -> bool:
    """Check entry-point module ownership without importing third-party code."""

    distribution = entry_point.dist
    if distribution is None:
        return False
    module = entry_point.value.partition(":")[0].strip()
    if not _MODULE_PATH.fullmatch(module):
        return False
    module_path = PurePosixPath(*module.split("."))

    source = module_path.with_suffix(".py")
    init = module_path / "__init__.py"
    prefix = module_path.name + "."
    files = snapshot if snapshot is not None else distribution.files or ()
    for item in files:
        member = item if isinstance(item, PurePosixPath) else PurePosixPath(str(item))
        if member not in (source, init) and not (
            member.name.startswith(prefix)
            and member.suffix.lower() in {".pyd", ".so"}
            and member.parent == module_path.parent
        ):
            continue
        if snapshot is None:
            return True
        # Re-stat candidates even when the inventory itself was reusable.
        exists = getattr(item.locate(), "exists", None)
        if callable(exists) and exists():
            return True
    direct_url_text = distribution.read_text("direct_url.json")
    if not direct_url_text:
        return False
    try:
        direct_url = json.loads(direct_url_text)
    except json.JSONDecodeError as error:
        raise DiscoveryError("editable direct_url.json is invalid") from error
    parsed = urlparse(direct_url.get("url", ""))
    if (
        direct_url.get("dir_info", {}).get("editable") is not True
        or parsed.scheme != "file"
        or parsed.netloc not in ("", "localhost")
    ):
        return False
    path = unquote(parsed.path)
    if os.name == "nt" and re.match(r"^/[A-Za-z]:", path):
        path = path[1:]
    root = Path(path)
    return any(
        candidate.is_file()
        for source_root in (root, root / "src")
        for candidate in (
            source_root / module_path.with_suffix(".py"),
            source_root / module_path / "__init__.py",
        )
    )


def discover_bundles(
    selected: Iterable[str] | None = None,
    *,
    registrations: Sequence[EntryPoint] | None = None,
    all_entry_points: Sequence[EntryPoint] | None = None,
) -> tuple[InstalledBundle, ...]:
    snapshot = current_entry_points()
    if snapshot is not None and registrations is None and all_entry_points is None:
        registrations = tuple(e for e in snapshot if e.group == ENTRY_POINT_GROUP)
        all_entry_points = snapshot
    wanted = None if selected is None else tuple(selected)
    wanted_set = None if wanted is None else frozenset(wanted)
    discovered = (
        tuple(entry_points(group=ENTRY_POINT_GROUP))
        if registrations is None
        else tuple(registrations)
    )
    candidates: dict[str, list[EntryPoint]] = {}
    for entry_point in discovered:
        if wanted_set is None or entry_point.name in wanted_set:
            candidates.setdefault(entry_point.name, []).append(entry_point)
    for bundle_id, items in candidates.items():
        if len(items) == 1:
            continue
        manifests: dict[bytes, list[EntryPoint]] = {}
        for registration in items:
            try:
                content = _manifest_path(registration).read_bytes()
            except (DiscoveryError, OSError) as error:
                raise DiscoveryError(
                    f"duplicate Bundle registration {bundle_id!r} cannot be verified"
                ) from error
            manifests.setdefault(content, []).append(registration)
        if len(manifests) != 1:
            raise DiscoveryError(f"duplicate Bundle registrations: {[bundle_id]}")
        # A wheel plus an editable install can publish the same static Bundle
        # descriptor. Treat that as one registration, while still rejecting
        # any disagreement in descriptor bytes. Prefer the wheel path so the
        # selected distribution remains independent of a source checkout.
        candidates[bundle_id] = [
            sorted(
                items,
                key=lambda item: (
                    _is_editable(item),
                    item.dist.metadata["Name"] or "" if item.dist else "",
                ),
            )[0]
        ]
    if wanted_set is not None:
        missing = wanted_set - candidates.keys()
        if missing:
            raise DiscoveryError(
                f"enabled Bundles are not installed: {sorted(missing)}"
            )

    every_entry_point = (
        _flatten_entry_points(entry_points())
        if all_entry_points is None
        else tuple(all_entry_points)
    )
    by_distribution = (
        _index_by_distribution(every_entry_point)
        if snapshot is not None and candidates
        else None
    )
    loaded: dict[str, InstalledBundle] = {}
    for bundle_id, items in candidates.items():
        registration = items[0]
        distribution = registration.dist
        if distribution is None:
            raise DiscoveryError(f"{bundle_id!r} has no distribution metadata")
        name = distribution.metadata["Name"]
        if not isinstance(name, str) or not name:
            raise DiscoveryError(f"{bundle_id!r} has no distribution name")
        # Reuse the standard wheel inventory for this registration only.
        # Preserve editable/custom finders and distinct same-name distributions.
        inventory = None
        record = None
        if snapshot is not None and type(distribution) is PathDistribution:
            record = distribution.read_text("RECORD")
            if record:
                inventory = distribution.files
        try:
            manifest_path = (
                _manifest_path(registration)
                if inventory is None
                else _manifest_path(registration, inventory)
            )
            manifest = load_manifest(manifest_path)
        except ManifestError as error:
            raise DiscoveryError(
                f"{bundle_id!r} manifest is invalid: {error}"
            ) from error
        if manifest.bundle_id != bundle_id:
            raise DiscoveryError(
                f"registration {bundle_id!r} does not match {manifest.bundle_id!r}"
            )
        if by_distribution is None:
            related = tuple(
                entry_point
                for entry_point in every_entry_point
                if entry_point.dist is not None
                and entry_point.dist.metadata["Name"] == name
                and entry_point.group != ENTRY_POINT_GROUP
            )
        else:
            related = tuple(by_distribution.get(name, ()))
        declared = {
            (entry_point.group, entry_point.name)
            for entry_point in manifest.activation.entry_points
        }
        installed = {(entry_point.group, entry_point.name) for entry_point in related}
        missing_entry_points = declared - installed
        if missing_entry_points:
            rendered = [
                f"{group}:{entry_name}"
                for group, entry_name in sorted(missing_entry_points)
            ]
            raise DiscoveryError(
                f"{bundle_id!r} declares uninstalled activation entry points: "
                f"{rendered}"
            )
        if inventory is not None and distribution.read_text("RECORD") != record:
            raise DiscoveryError("wheel RECORD changed during discovery")
        dangling_entry_points = [
            entry_point
            for entry_point in related
            if (entry_point.group, entry_point.name) in declared
            and not _entry_point_target_is_packaged(
                entry_point,
                inventory if entry_point.dist is distribution else None,
            )
        ]
        if dangling_entry_points:
            rendered = [
                f"{entry_point.group}:{entry_point.name} -> "
                f"{entry_point.value.partition(':')[0]}"
                for entry_point in sorted(
                    dangling_entry_points,
                    key=lambda item: (item.group, item.name),
                )
            ]
            raise DiscoveryError(
                f"{bundle_id!r} declares activation entry-point targets not "
                f"packaged by its distribution: {rendered}"
            )
        loaded[bundle_id] = InstalledBundle(
            bundle_id,
            name,
            distribution.version,
            manifest_path,
            manifest,
            related,
        )
    order = wanted if wanted is not None else tuple(sorted(loaded))
    return tuple(loaded[bundle_id] for bundle_id in order)


def discover_bundle_inventory(
    *,
    registrations: Sequence[EntryPoint] | None = None,
    all_entry_points: Sequence[EntryPoint] | None = None,
) -> tuple[tuple[InstalledBundle, ...], tuple[DiscoveryDiagnostic, ...]]:
    """Discover every registration while quarantining failures by Bundle id.

    Inventory is intentionally tolerant so one broken, disabled distribution
    cannot hide unrelated installed Bundles. Targeted operations and launch
    continue to call :func:`discover_bundles` and therefore remain strict.
    """

    discovered = (
        tuple(entry_points(group=ENTRY_POINT_GROUP))
        if registrations is None
        else tuple(registrations)
    )
    every_entry_point = (
        _flatten_entry_points(entry_points())
        if all_entry_points is None
        else tuple(all_entry_points)
    )
    bundles: list[InstalledBundle] = []
    diagnostics: list[DiscoveryDiagnostic] = []
    for bundle_id in sorted({registration.name for registration in discovered}):
        try:
            bundles.extend(
                discover_bundles(
                    (bundle_id,),
                    registrations=discovered,
                    all_entry_points=every_entry_point,
                )
            )
        except (DiscoveryError, OSError) as error:
            diagnostics.append(DiscoveryDiagnostic(bundle_id, str(error)))
    return tuple(bundles), tuple(diagnostics)
