"""CPU-only strict raw binding and failed-start semantics for H4 candidate."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = Path(os.environ.get("ECPA_H4_TEST_BASE", str(ROOT)))


def load(name, path, monkeypatch):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def intake(monkeypatch):
    monkeypatch.syspath_prepend(str(BASE))
    import experiments.formal_campaign as package

    mirror = ROOT / "experiments/formal_campaign"
    monkeypatch.setattr(package, "__path__", [str(mirror), *package.__path__])
    load(
        "experiments.formal_campaign.h4_owned_resources",
        mirror / "h4_owned_resources.py",
        monkeypatch,
    )
    provenance = load(
        "experiments.formal_campaign.source_provenance",
        mirror / "source_provenance.py",
        monkeypatch,
    )
    monkeypatch.setattr(package, "source_provenance", provenance, raising=False)
    return load(
        "experiments.formal_campaign.h4_source_owned_intake",
        mirror / "h4_source_owned_intake.py",
        monkeypatch,
    )


def bind(root, name, value):
    path = root / name
    path.write_text(json.dumps(value))
    return {
        "path": name,
        "sha256": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def failed_record(root, intake):
    from experiments.formal_campaign import source_provenance

    identity = {"server_pid": None, "server_start_ticks": None, "boot_id": "CPU-only"}
    snapshot = bind(
        root,
        "process.json",
        {
            "process_identity": identity,
            "source_owned_pair": {
                "resources": None,
                "activation": None,
                "cost_observation": None,
            },
        },
    )
    receipt = bind(
        root,
        "receipt.json",
        {
            "source_provenance_protocol_binding": {
                name: "sha256:" + "0" * 64
                for name in source_provenance.H4_SOURCE_OWNED_FILES
            }
        },
    )
    return {
        "status": "failed",
        "process_identity": identity,
        "artifacts": {
            "process_snapshot": snapshot,
            "deployment_receipt": receipt,
        },
    }


def test_failed_attempt_does_not_invent_activation_or_resources(tmp_path, intake):
    record = failed_record(tmp_path, intake)
    result = intake.verify_start(record, {}, tmp_path)
    assert result == {
        "activation_verified": False,
        "resource_coverage": "unverified-failed-start",
    }
    record["status"] = "complete"
    with pytest.raises(ValueError, match="lacks source-owned raw evidence"):
        intake.verify_start(record, {}, tmp_path)


def test_source_owned_receipt_cannot_omit_new_published_helpers(tmp_path, intake):
    record = failed_record(tmp_path, intake)
    record["artifacts"]["deployment_receipt"] = bind(tmp_path, "legacy.json", {})
    with pytest.raises(ValueError, match="outside admitted source"):
        intake.verify_start(record, {}, tmp_path)


def test_source_owned_artifact_cannot_escape_or_change_bytes(tmp_path, intake):
    reference = bind(tmp_path, "bound.json", {})
    assert intake.checked(tmp_path, reference) == tmp_path / "bound.json"
    (tmp_path / "bound.json").write_bytes(b"changed")
    with pytest.raises(ValueError, match="digest differs"):
        intake.checked(tmp_path, reference)
    with pytest.raises(ValueError, match="escapes run root"):
        intake.checked(tmp_path, dict(reference, path="../outside.json"))


def test_h4_extra_source_domain_preserves_h3_default(intake):
    from experiments.formal_campaign import source_provenance as source

    for family in ("h3", "h4"):
        version = 3 if family == "h3" else 2
        names = {
            "source_provenance.py",
            f"{family}_registration.py",
            f"{family}-deployment-receipt-v{version}.schema.json",
        }
        binding = {
            name: source.digest(
                (ROOT / "experiments/formal_campaign" / name).read_bytes()
            )
            for name in names
        }
        source.validate_protocol_binding(binding, family)
        if family == "h3":
            with pytest.raises(ValueError, match="cannot replace H3"):
                source.bind_protocol_source(
                    None, "unused", family, h4_source_owned=True
                )
            with pytest.raises(ValueError, match="incomplete"):
                source.validate_protocol_binding(
                    binding | {"h4_owned_resources.py": "sha256:" + "0" * 64}, family
                )
            continue
        extras = {
            name: source.digest(
                (ROOT / "experiments/formal_campaign" / name).read_bytes()
            )
            for name in source.H4_SOURCE_OWNED_FILES
        }
        source.validate_protocol_binding(binding | extras, family)
        incomplete = binding | extras
        incomplete.pop("h4_owned_resources.py")
        with pytest.raises(ValueError, match="incomplete"):
            source.validate_protocol_binding(incomplete, family)


def cost_fixture():
    wrapper = {"pid": 1, "start_ticks": 1, "session": 1, "boot_id": "fixture"}
    product = dict(wrapper, pid=2, start_ticks=2)
    # Huge common qualification interval is retained, but is not subtracted
    # from an inclusive number: headline timing directly starts at Popen.
    launch = {
        "schema": "ecpa-h4-product-launch-timing/v1",
        "clock": "CLOCK_MONOTONIC_RAW",
        "wrapper_kernel": wrapper,
        "product_kernel": product,
        "qualification_begin_ns": 200,
        "qualification_end_ns": 10_000_000_000,
        "product_popen_before_ns": 10_000_000_000,
        "product_popen_after_ns": 10_000_000_010,
    }
    phases = ("discovery", "validation", "planning", "rendering", "evidence_setup")
    cost = {
        "schema": "ecpa-h4-source-owned-cost-observation/v1",
        "clock": "CLOCK_MONOTONIC_RAW",
        "phase_bins": "unobserved",
        "measurement_scope": "actual-product-Popen-to-health200",
        "wrapper_start_ns": 200,
        "common_qualification_phases": {
            phase: {"start_ns": 100 + index * 20, "end_ns": 120 + index * 20}
            for index, phase in enumerate(phases)
        },
        "health_observation": {"status_code": 200, "observed_ns": 10_250_000_000},
    }
    raw = {
        "startup_start_ns": 10_000_000_000,
        "ready_ns": 10_250_000_000,
        "startup_phases": dict.fromkeys((*phases, "worker_loading")),
    }
    return raw, cost, launch, {"measurement_root": product}, wrapper, product


def test_qualification_excluded_but_actual_product_cost_retained(intake):
    args = cost_fixture()
    result = intake.verify_cost_observation(*args)
    assert result["qualification_excluded"] and result["phase_bins"] == "unobserved"
    raw = args[0]
    assert (raw["ready_ns"] - raw["startup_start_ns"]) / 1e6 == 250


@pytest.mark.parametrize("mutation", ("inclusive", "fake_zero", "wrong_epoch", "clock"))
def test_cost_scope_rejects_pollution_or_invented_observations(intake, mutation):
    args = cost_fixture()
    raw, cost, launch, archive, _, _ = args
    if mutation == "inclusive":
        raw["startup_start_ns"] = cost["wrapper_start_ns"]
    elif mutation == "fake_zero":
        raw["startup_phases"]["discovery"] = {"start_ns": 1, "end_ns": 1}
    elif mutation == "wrong_epoch":
        archive["measurement_root"] = dict(launch["product_kernel"], start_ticks=99)
    else:
        launch["clock"] = "CLOCK_MONOTONIC"
    with pytest.raises(ValueError, match="cost scope|timing"):
        intake.verify_cost_observation(*args)


def test_failed_trace_is_bound_without_inventing_metrics(tmp_path, intake):
    record = failed_record(tmp_path, intake)
    snapshot = json.loads((tmp_path / "process.json").read_bytes())
    snapshot["failed_product_traces"] = [
        bind(tmp_path, "partial.json", {"error": "TimeoutError"})
    ]
    record["artifacts"]["process_snapshot"] = bind(tmp_path, "process.json", snapshot)
    assert not intake.verify_start(record, {}, tmp_path)["activation_verified"]
    (tmp_path / "partial.json").write_bytes(b"changed")
    with pytest.raises(ValueError, match="digest"):
        intake.verify_start(record, {}, tmp_path)


def test_cost_chain_replays_manager_and_parallel_workers(tmp_path, intake, monkeypatch):
    from experiments.formal_campaign import h4_pair_activation

    raw, cost, launch, archive, wrapper, product = cost_fixture()
    record = failed_record(tmp_path, intake)
    record.update(
        status="complete",
        arm="ecpa",
        start_id="cpu",
        cleanup={"devices_reclaimed": False},
    )
    identity = dict(server_pid=1, server_start_ticks=1, boot_id="fixture")
    record["process_identity"] = identity
    root = tmp_path / "cpu/activation"
    (root / "product-trace").mkdir(parents=True)
    roster = {f"worker/{i}": {"kernel": dict(product, pid=i + 4)} for i in range(2)}
    ready = dict(
        arm="ecpa",
        actual_manager=product,
        actual_host=dict(product, pid=3),
        health_ready_monotonic_raw_ns=raw["ready_ns"],
        actual_roster={
            "ascend_kvcompress": roster,
            "request_lifecycle_profiler": roster,
        },
        native_launch={"VLLM_ECPA_LAUNCH_ID": "L"},
    )
    cost.update(
        phase_bins="product-trace/v1",
        entry_release_ns=raw["ready_ns"] + 5,
        activation_ready=bind(tmp_path, "cpu/activation/activation-ready.json", ready),
    )
    launch["argv"] = ["manager"]
    cost["product_launch"] = bind(
        tmp_path, "cpu/activation/actual-product-launch-timing.json", launch
    )
    bind(root, "actual-launch-intent.json", {"argv": launch["argv"]})
    roles = dict.fromkeys(("manager", "host", "accelerator"), {})
    bind(
        root,
        "spec.json",
        {"health_url": "fixture", "runtime_wheels": roles, "python": "python"},
    )
    closure = dict(
        schema="ecpa-h3-actual-runtime-source-closure/v1",
        actual_runtime=dict(
            python="python",
            distributions=dict.fromkeys(
                roles, dict(origin="/a", payload={"/a": "hash"})
            ),
        ),
        sources=dict.fromkeys(roles, {"Python": {"a": "hash"}, "native_ELF": {}}),
    )
    cost["runtime_closure"] = bind(
        tmp_path, "cpu/activation/actual-runtime-source-closure.json", closure
    )
    cost["health_observation"]["url"] = "fixture"
    raw.update(
        launch_definition={"environment": {"ECPA_H4_MAPPING_SHA256": "a" * 64}},
        requests=[{"dispatch_ns": raw["ready_ns"] + 10}],
        resources=dict(
            cpu_ms=1,
            peak_host_rss_bytes=1,
            peak_device_memory_bytes=1,
            process_messages=8,
            evidence_bytes=512,
        ),
        entry_release_ns=cost["entry_release_ns"],
    )
    refs = {}
    for slot, (path, k) in intake.trace_files(root / "product-trace", ready).items():
        names = intake.MANAGER_PHASES if slot == "manager" else ["worker_loading"]
        start = raw["startup_start_ns"] + (50 if slot == "manager" else 200 + k["pid"])
        with path.open("w") as stream:
            for name in names:
                row = dict(
                    phase=name,
                    start_ns=start,
                    end_ns=start + 10,
                    duration_ns=10,
                    clock="CLOCK_MONOTONIC_RAW",
                    kernel=k,
                    launch_id="L",
                    error=None,
                )
                stream.write(json.dumps(row) + "\n")
                start += 20
        refs[slot] = {
            "path": str(path.relative_to(tmp_path)),
            "sha256": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    cost["product_traces"] = refs
    raw["startup_phases"] = intake.replay_product(
        tmp_path,
        root / "product-trace",
        ready,
        refs,
        raw["startup_start_ns"],
        raw["ready_ns"],
        raw["entry_release_ns"],
    )
    claim = dict(
        resources=bind(tmp_path, "resource.json", {}),
        activation=bind(
            root.parent.parent, "cpu/activation/activation-guard-receipt.json", {}
        ),
        cost_observation=bind(tmp_path, "cpu/cost-observation.json", cost),
    )
    record["artifacts"]["process_snapshot"] = bind(
        tmp_path,
        "snapshot.json",
        dict(process_identity=identity, source_owned_pair=claim),
    )
    monkeypatch.setattr(
        intake,
        "verify_archive",
        lambda *args: dict(archive, device_coverage="observed"),
    )
    monkeypatch.setattr(
        h4_pair_activation,
        "verify_archived_activation",
        lambda *a, **kw: dict(process_messages=8, evidence_bytes=512),
    )
    assert intake.verify_start(record, raw, tmp_path)["cost_observation"][
        "qualification_excluded"
    ]
    for key in ("process_messages", "evidence_bytes"):
        original = raw["resources"][key]
        for bad in (None, 0, original + 1, True):
            raw["resources"][key] = bad
            with pytest.raises(ValueError, match=key):
                intake.verify_start(record, raw, tmp_path)
        raw["resources"][key] = original
    broken = json.loads(json.dumps(closure))
    broken["sources"]["accelerator"]["native_ELF"]["ops.so"] = "changed"
    with pytest.raises(ValueError, match="installed runtime"):
        intake.verify_runtime_roles(
            broken, {"python": "python", "runtime_wheels": roles}
        )
    del broken["actual_runtime"]["distributions"]["accelerator"]
    with pytest.raises(ValueError, match="roles"):
        intake.verify_runtime_roles(
            broken, {"python": "python", "runtime_wheels": roles}
        )
    raw["startup_phases"]["planning"] = cost["common_qualification_phases"]["planning"]
    with pytest.raises(ValueError, match="replay differs"):
        intake.verify_start(record, raw, tmp_path)
