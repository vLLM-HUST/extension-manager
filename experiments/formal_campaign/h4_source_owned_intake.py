"""Independent H4 activation/resource intake for the explicit original scope."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from experiments.formal_campaign.h4_owned_resources import verify_archive


def checked(root, reference):
    if not isinstance(reference, dict) or set(reference) != {"path", "sha256"}:
        raise ValueError("H4 source-owned artifact lacks strict reference")
    path = (root / reference["path"]).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError("H4 source-owned artifact escapes run root or is absent")
    raw = path.read_bytes()
    if "sha256:" + hashlib.sha256(raw).hexdigest() != reference["sha256"]:
        raise ValueError("H4 source-owned raw artifact digest differs")
    return path


MANAGER_PHASES = ("discovery", "validation", "planning", "rendering", "evidence_setup")


def trace_files(directory, ready):
    """Select only admitted process epochs. API and scheduler are not workers."""
    roster = ready["actual_roster"]
    workers = roster["ascend_kvcompress"]
    slots = {"worker/0", "worker/1"}
    if any(
        {s for s in roster[name] if s.startswith("worker/")} != slots
        for name in ("ascend_kvcompress", "request_lifecycle_profiler")
    ):
        raise ValueError("unexpected TP2 roster")
    kernels = {}
    for slot in sorted(slots):
        kernel = workers[slot]["kernel"]
        if kernel != roster["request_lifecycle_profiler"][slot]["kernel"]:
            raise ValueError("different loader epochs")
        kernels[slot] = kernel
    if kernels["worker/0"]["pid"] == kernels["worker/1"]["pid"]:
        raise ValueError("duplicate worker epoch")
    if ready["arm"] == "ecpa":
        kernels["manager"] = ready["actual_manager"]
    return {
        slot: (directory / f"{k['pid']}-{k['start_ticks']}.jsonl", k)
        for slot, k in kernels.items()
    }


def replay_product(root, directory, ready, refs, begin, health, release):
    """Reconstruct disjoint Manager observations and parallel TP2 envelope."""
    if type(release) is not int or release < health:
        raise ValueError("entry released before HTTP readiness")
    files = trace_files(directory, ready)
    if set(refs) != set(files):
        raise ValueError("product trace slot set differs")
    phases = dict.fromkeys((*MANAGER_PHASES, "worker_loading"))
    workers = []
    launch_id = ready["native_launch"]["VLLM_ECPA_LAUNCH_ID"]
    for slot, (path, kernel) in files.items():
        if refs[slot] is None:
            if path.exists():
                raise ValueError("product trace omitted")
            continue
        if checked(root, refs[slot]) != path.resolve() or path.is_symlink():
            raise ValueError("product trace belongs to another epoch")
        payload = path.read_bytes()
        if payload and not payload.endswith(b"\n"):
            raise ValueError("incomplete product trace")
        rows = [json.loads(line) for line in payload.splitlines()]
        expected = MANAGER_PHASES if slot == "manager" else ("worker_loading",)
        cursor = begin
        seen = []
        for row in rows:
            if (
                not isinstance(row, dict)
                or not {
                    "phase",
                    "kernel",
                    "clock",
                    "start_ns",
                    "end_ns",
                    "duration_ns",
                    "error",
                    "launch_id",
                }
                <= row.keys()
            ):
                raise ValueError("incomplete product timing row")
            name = row["phase"]
            start, end = row["start_ns"], row["end_ns"]
            if (
                name not in expected
                or name in seen
                or row["kernel"] != kernel
                or kernel["boot_id"] != ready["actual_host"]["boot_id"]
                or row["clock"] != "CLOCK_MONOTONIC_RAW"
                or row["error"] is not None
                or type(start) is not int
                or type(end) is not int
                or not cursor <= start < end <= release
                or (slot == "manager" and end > health)
                or type(row["duration_ns"]) is not int
                or row["duration_ns"] != end - start
            ):
                raise ValueError("invalid product phase or epoch")
            seen.append(name)
            cursor = end
            interval = {"start_ns": start, "end_ns": end}
            if slot == "manager":
                phases[name] = interval
            else:
                if row["launch_id"] != launch_id:
                    raise ValueError("worker launch differs")
                workers.append(interval)
        if seen != [name for name in expected if name in seen]:
            raise ValueError("product phase order differs")
    if workers:
        start = min(i["start_ns"] for i in workers)
        if any(i and i["end_ns"] > start for i in phases.values()):
            raise ValueError("worker precedes Manager handoff")
    if len(workers) == 2:
        phases["worker_loading"] = {
            "start_ns": start,
            "end_ns": max(i["end_ns"] for i in workers),
        }
    return phases


def verify_cost_observation(raw, cost, launch, archive, expected_root, product):
    """Join excluded audit clocks and actual product timing to observed epochs."""
    if (
        cost["schema"] != "ecpa-h4-source-owned-cost-observation/v1"
        or launch["schema"] != "ecpa-h4-product-launch-timing/v1"
        or cost["clock"] != "CLOCK_MONOTONIC_RAW"
        or launch["clock"] != "CLOCK_MONOTONIC_RAW"
        or cost["phase_bins"] not in ("unobserved", "product-trace/v1")
        or cost["measurement_scope"] != "actual-product-Popen-to-health200"
        or launch["wrapper_kernel"] != expected_root
        or launch["product_kernel"] != product
        or archive.get("measurement_root") != product
    ):
        raise ValueError("H4 cost scope or independently sampled product epoch differs")
    health = cost["health_observation"]
    begin, end = launch["product_popen_before_ns"], health["observed_ns"]
    clocks = (
        cost["wrapper_start_ns"],
        launch["qualification_begin_ns"],
        launch["qualification_end_ns"],
        begin,
        launch["product_popen_after_ns"],
        end,
    )
    if (
        any(type(t) is not int or t <= 0 for t in clocks)
        or tuple(sorted(clocks)) != clocks
        or launch["qualification_end_ns"] != begin
        or end <= begin
        or health["status_code"] != 200
        or (raw["startup_start_ns"], raw["ready_ns"]) != (begin, end)
        or (
            cost["phase_bins"] == "unobserved"
            and (
                "entry_release_ns" in raw
                or any(value is not None for value in raw["startup_phases"].values())
            )
        )
    ):
        raise ValueError("H4 actual Popen/health timing or unobserved bins differ")
    phases = cost["common_qualification_phases"]
    order = ("discovery", "validation", "planning", "rendering", "evidence_setup")
    if set(phases) != set(order):
        raise ValueError("common qualification raw phases are incomplete")
    cursor = None
    for phase in order:
        interval = phases[phase]
        start, finish = interval["start_ns"], interval["end_ns"]
        if (
            type(start) is not int
            or type(finish) is not int
            or start < 0
            or finish < start
            or (cursor is not None and start != cursor)
        ):
            raise ValueError("common qualification raw phase clocks differ")
        cursor = finish
    if cursor != cost["wrapper_start_ns"]:
        raise ValueError("common qualification was included in product startup")
    return {
        "scope": cost["measurement_scope"],
        "phase_bins": cost["phase_bins"],
        "qualification_excluded": True,
    }


def verify_runtime_roles(closure, spec):
    """Check the bound probe covered every declared wheel and import origin."""
    runtime = closure["actual_runtime"]
    expected = set(spec["runtime_wheels"])
    if (
        closure["schema"] != "ecpa-h3-actual-runtime-source-closure/v1"
        or runtime["python"] != spec["python"]
        or not {"manager", "host", "accelerator"} <= expected
        or set(runtime["distributions"]) != expected
        or set(closure["sources"]) != expected
    ):
        raise ValueError("runtime closure roles or interpreter differ")
    for role, dist in runtime["distributions"].items():
        if (
            dist["origin"] not in dist["payload"]
            or not closure["sources"][role]["Python"]
        ):
            raise ValueError("runtime import origin or source coverage differs")
        installed = {}
        for path, digest in dist["payload"].items():
            parts = path.split("/")
            for index in range(1, len(parts)):
                installed.setdefault("/".join(parts[index:]), []).append(digest)
        sources = closure["sources"][role]
        for group in ("Python", "native_ELF"):
            for name, digest in sources[group].items():
                relative = name.split(".data/purelib/")[-1].split(".data/platlib/")[-1]
                if installed.get(relative) != [digest]:
                    raise ValueError(
                        "wheel source differs from installed runtime payload"
                    )


def verify_device_cleanup(root, record, pin):
    """A failed cleanup remains negative. Replay any positive claim from raw SMI."""
    from experiments.formal_campaign.h4_npu_observation import (
        decode_observation,
        reclaimed,
    )

    if record["cleanup"]["devices_reclaimed"] is not True:
        return
    run = root / record["start_id"]
    report = json.loads(
        checked(root, record["artifacts"]["cleanup_report"]).read_bytes()
    )
    obs = report["device_observation"]
    if (
        obs["command"][-3:] != ["cleanup", "--mapping-sha256", pin]
        or obs["returncode"] != 0
        or checked(root, obs["stdout"]) != (run / "device-cleanup.stdout").resolve()
    ):
        raise ValueError("cleanup command differs from frozen mapping")
    body = json.loads((run / "device-cleanup.stdout").read_bytes())
    original = body["original_command"]
    raw, err = decode_observation(original, pin)
    if (
        body["devices_reclaimed"] is not True
        or not reclaimed(raw, original["physical_devices"])
        or raw != (run / "terminal-npu-smi.stdout").read_bytes()
        or err != (run / "terminal-npu-smi.stderr").read_bytes()
        or original != json.loads((run / "terminal-npu-smi.json").read_bytes())
    ):
        raise ValueError("cleanup differs from original NPU observation")


def verify_start(record, raw, artifact_root):
    """A failed attempt does not assert absent activation/resource evidence."""
    root = Path(artifact_root).resolve()
    from experiments.formal_campaign import source_provenance

    receipt = json.loads(
        checked(root, record["artifacts"]["deployment_receipt"]).read_bytes()
    )
    if not set(receipt.get("source_provenance_protocol_binding", {})).issuperset(
        source_provenance.H4_SOURCE_OWNED_FILES
    ):
        raise ValueError("H4 source-owned helpers are outside admitted source")
    snapshot = json.loads(
        checked(root, record["artifacts"]["process_snapshot"]).read_bytes()
    )
    if snapshot["process_identity"] != record["process_identity"]:
        raise ValueError("H4 source-owned observer root differs")
    claim = snapshot.get("source_owned_pair")
    if not isinstance(claim, dict) or set(claim) != {
        "resources",
        "activation",
        "cost_observation",
    }:
        raise ValueError("H4 source-owned raw archive declaration absent")
    complete = record["status"] == "complete"
    paths = {}
    for name, reference in claim.items():
        if reference is None:
            if complete:
                raise ValueError("complete H4 start lacks source-owned raw evidence")
        else:
            paths[name] = checked(root, reference)
    if not complete:
        if any(
            raw.get("resources", {}).get(k) is not None
            for k in ("process_messages", "evidence_bytes")
        ):
            raise ValueError("failed start cannot claim Host evidence costs")
        if record.get("cleanup", {}).get("devices_reclaimed"):
            from experiments.formal_campaign.h4_npu_observation import mapping_pin

            verify_device_cleanup(root, record, mapping_pin(raw["launch_definition"]))
        if record.get("metrics"):
            raise ValueError("failed product start cannot claim metrics")
        for ref in snapshot.get("failed_product_traces", []):
            checked(root, ref)
        if "failed_product_launch" in snapshot:
            checked(root, snapshot["failed_product_launch"])
        return {
            "activation_verified": False,
            "resource_coverage": "unverified-failed-start",
        }
    identity = record["process_identity"]
    expected = {
        "pid": identity["server_pid"],
        "start_ticks": identity["server_start_ticks"],
        "session": identity["server_pid"],
        "boot_id": identity["boot_id"],
    }
    values = {
        key: raw["resources"][key]
        for key in ("cpu_ms", "peak_host_rss_bytes", "peak_device_memory_bytes")
    }
    from experiments.formal_campaign.h4_npu_observation import mapping_pin

    pin = mapping_pin(raw["launch_definition"])
    verify_device_cleanup(root, record, pin)
    archive = verify_archive(paths["resources"], expected, values, pin)
    if archive["device_coverage"] != "observed":
        raise ValueError("complete H4 resource study lacks actual device observation")
    from experiments.formal_campaign.h4_pair_activation import (
        verify_archived_activation,
    )

    run_dir = root / record["start_id"]
    if (
        paths["activation"]
        != (run_dir / "activation" / "activation-guard-receipt.json").resolve()
    ):
        raise ValueError("H4 activation receipt belongs to another start")
    result = verify_archived_activation(
        run_dir, raw["launch_definition"], expected, resource_archive=paths["resources"]
    )
    for key in ("process_messages", "evidence_bytes"):
        count = raw["resources"].get(key)
        if type(count) is not int or count <= 0 or count != result[key]:
            raise ValueError(f"{key} differs from final Host journal")
    ready = json.loads((run_dir / "activation" / "activation-ready.json").read_bytes())
    product = (
        ready["actual_manager"] if ready["arm"] == "ecpa" else ready["actual_host"]
    )
    cost = json.loads(paths["cost_observation"].read_bytes())
    launch_path = checked(root, cost["product_launch"])
    if (
        launch_path
        != (run_dir / "activation" / "actual-product-launch-timing.json").resolve()
    ):
        raise ValueError("H4 product timing belongs to another start")
    launch = json.loads(launch_path.read_bytes())
    intent = json.loads(
        (run_dir / "activation" / "actual-launch-intent.json").read_bytes()
    )
    if launch["argv"] != intent["argv"]:
        raise ValueError("product cost timing command differs from actual Popen")
    spec = json.loads((run_dir / "activation" / "spec.json").read_bytes())
    if cost["health_observation"]["url"] != spec["health_url"]:
        raise ValueError(
            "product readiness endpoint differs from registered configuration"
        )
    timing = verify_cost_observation(raw, cost, launch, archive, expected, product)
    if timing["phase_bins"] == "product-trace/v1":
        if paths["cost_observation"] != (run_dir / "cost-observation.json").resolve():
            raise ValueError("cost observation belongs to another start")
        if (
            checked(root, cost["activation_ready"])
            != (run_dir / "activation/activation-ready.json").resolve()
        ):
            raise ValueError("activation readiness belongs to another start")
        closure_path = checked(root, cost["runtime_closure"])
        if (
            closure_path
            != (run_dir / "activation/actual-runtime-source-closure.json").resolve()
        ):
            raise ValueError("runtime closure belongs to another start")
        verify_runtime_roles(json.loads(closure_path.read_bytes()), spec)
        release = cost["entry_release_ns"]
        if (
            type(release) is not int
            or ready["arm"] != record["arm"]
            or expected["boot_id"] != product["boot_id"]
            or expected["boot_id"] != ready["actual_host"]["boot_id"]
            or raw["resources"].get("gate_open_ms") is not None
            or release != raw.get("entry_release_ns")
            or not raw["startup_start_ns"]
            <= ready["health_ready_monotonic_raw_ns"]
            <= release
            or any(r["dispatch_ns"] < release for r in raw["requests"])
        ):
            raise ValueError("entry release or arm differs")
        replayed = replay_product(
            root,
            run_dir / "activation" / "product-trace",
            ready,
            cost["product_traces"],
            raw["startup_start_ns"],
            raw["ready_ns"],
            release,
        )
        if replayed != raw["startup_phases"]:
            raise ValueError("product phase replay differs")
    return {
        "cost_observation": timing,
        "activation_verified": True,
        "resource_coverage": "complete",
        "activation": result,
    }
