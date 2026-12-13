from __future__ import annotations

import hashlib
import importlib.util
import json
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = ROOT / "experiments/formal_campaign"


def load_runner():
    sys.path.insert(0, str(SCRIPT_DIR))
    spec = importlib.util.spec_from_file_location("h4_runner", SCRIPT_DIR / "run_h4.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def campaign_file(root: Path) -> Path:
    workload = root / "workload.json"
    workload.write_text(
        json.dumps(
            {
                "prompt": "fixture",
                "max_tokens": 2,
                "temperature": 0.0,
                "seed": 12012,
                "warmup_requests": 1,
                "measured_requests": 4,
                "min_successful_measured_requests": 4,
                "concurrency": 2,
                "request_timeout_seconds": 5,
                "success_status": 200,
                "require_nonempty_completion": True,
            }
        )
        + "\n"
    )
    digest = "sha256:" + hashlib.sha256(workload.read_bytes()).hexdigest()
    campaign = root / "campaign.json"
    campaign.write_text(
        json.dumps(
            {
                "schema": "ecpa-h4-minimal-matched-cell-campaign/v1",
                "campaign_id": "H4-matched-cost-v1",
                "cell_id": "compatible-resource-pair.sampled-invocation",
                "planned_starts": 9,
                "formal_h4_result": False,
                "performance_result": False,
                "score_eligible": False,
                "arms": [
                    {"id": arm}
                    for arm in (
                        "vanilla-vllm-entry-points",
                        "manual-integration",
                        "ecpa",
                    )
                ],
                "schedule": [
                    {
                        "order": [
                            "vanilla-vllm-entry-points",
                            "manual-integration",
                            "ecpa",
                        ]
                    },
                    {
                        "order": [
                            "manual-integration",
                            "ecpa",
                            "vanilla-vllm-entry-points",
                        ]
                    },
                    {
                        "order": [
                            "ecpa",
                            "vanilla-vllm-entry-points",
                            "manual-integration",
                        ]
                    },
                ],
                "fixed_identity": {
                    "manager_commit": "1" * 40,
                    "host_commit": "2" * 40,
                    "accelerator_commit": "3" * 40,
                    "plugins": {"fixture": {"commit": "4" * 40}},
                    "model_digest": "sha256:" + "5" * 64,
                    "hardware": "fixture hardware",
                    "topology": "fixture TP2",
                    "host_version": "fixture-host",
                    "accelerator_version": "fixture-accelerator",
                    "warm_state": "cold",
                },
                "workload": {"path": workload.name, "sha256": digest},
            }
        )
        + "\n"
    )
    return campaign


def exact_receipt(runner, campaign, launch):
    fixed = campaign["fixed_identity"]
    host_admission = {
        "schema": "ecpa-host-source-admission/v1",
        "repository": "vLLM-HUST/vllm-hust",
        "remote": "https://github.com/vLLM-HUST/vllm-hust.git",
        "candidate_commit": fixed["host_commit"],
        "main_commit": fixed["host_commit"],
        "candidate_reachable": True,
        "candidate_merged_to_main": True,
    }
    return {
        "schema": "ecpa-h4-deployment-receipt/v1",
        "registration_state": "registered",
        "admissible": True,
        "evidence_mode": "formal-real",
        "campaign_sha256": campaign["_sha256"],
        "launch_spec_sha256": runner.canonical_digest(launch),
        "host_source_admission_sha256": runner.canonical_digest(host_admission),
        "host_source_admission": host_admission,
        "campaign_id": campaign["campaign_id"],
        "cell_id": campaign["cell_id"],
        "arm_command_digests": {
            arm: runner.canonical_digest(definition)
            for arm, definition in launch["arms"].items()
        },
        "manager_commit": fixed["manager_commit"],
        "host_commit": fixed["host_commit"],
        "accelerator_commit": fixed["accelerator_commit"],
        "plugin_commits": {
            name: value["commit"] for name, value in fixed["plugins"].items()
        },
        "model_digest": fixed["model_digest"],
        "workload_digest": campaign["workload"]["sha256"],
        "hardware": fixed["hardware"],
        "topology": fixed["topology"],
        "issuer": {
            "kind": "ecpa-h4-registration-transition/v1",
            "manager_repository": "vLLM-HUST/extension-manager",
            "manager_remote": "https://github.com/vLLM-HUST/extension-manager.git",
            "host_repository": "vLLM-HUST/vllm-hust",
            "host_remote": "https://github.com/vLLM-HUST/vllm-hust.git",
            "manager_main_commit": fixed["manager_commit"],
            "host_main_commit": fixed["host_commit"],
        },
    }


def launch_spec():
    arms = {}
    for arm in (
        "vanilla-vllm-entry-points",
        "manual-integration",
        "ecpa",
    ):
        arms[arm] = {
            "phase_commands": {},
            "server_command": ["python", "-m", "vllm.entrypoints.openai.api_server"],
            "environment": {"H4_ARM": arm},
            "evidence_paths": [],
            "served_model": "Qwen2.5-14B-Instruct",
        }
    return {
        "schema": "ecpa-h4-launch-spec/v1",
        "arms": arms,
        "health_url": "http://127.0.0.1:18080/health",
        "endpoint_url": "http://127.0.0.1:18080/v1/completions",
        "host": "127.0.0.1",
        "port": 18080,
        "startup_timeout_seconds": 600,
        "container_digest": "sha256:" + "1" * 64,
        "device_cleanup_command": ["false"],
    }


def test_validate_only_inputs_bind_frozen_campaign_and_all_arms(tmp_path: Path):
    runner = load_runner()
    campaign = runner.load_h4_campaign(campaign_file(tmp_path))
    launch = launch_spec()
    receipt = exact_receipt(runner, campaign, launch)
    path = tmp_path / "receipt.json"
    path.write_text("{}")
    runner.validate_receipt(receipt, campaign, path)
    runner.validate_launch_spec(launch, receipt)


def test_launch_spec_mutation_after_registration_is_rejected(tmp_path: Path):
    runner = load_runner()
    campaign = runner.load_h4_campaign(campaign_file(tmp_path))
    launch = launch_spec()
    receipt = exact_receipt(runner, campaign, launch)
    launch["arms"]["ecpa"]["environment"]["UNREGISTERED"] = "1"
    with pytest.raises(ValueError, match="differs from registered command"):
        runner.validate_launch_spec(launch, receipt)


def test_runner_executes_requests_and_reclaims_fixture_process(tmp_path: Path):
    runner = load_runner()
    campaign = runner.load_h4_campaign(campaign_file(tmp_path))
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    fixture = ROOT / "tests/fixtures/h4_http_server.py"
    launch = launch_spec()
    launch.update(
        {
            "health_url": f"http://127.0.0.1:{port}/health",
            "endpoint_url": f"http://127.0.0.1:{port}/v1/completions",
            "port": port,
            "startup_timeout_seconds": 10,
            "device_cleanup_command": ["true"],
        }
    )
    for definition in launch["arms"].values():
        definition["server_command"] = [sys.executable, str(fixture), str(port)]
    receipt_value = exact_receipt(runner, campaign, launch)
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt_value) + "\n")
    record = runner.execute_start(
        campaign,
        receipt_path,
        launch,
        tmp_path / "runs",
        1,
        "vanilla-vllm-entry-points",
    )
    assert record["status"] == "complete"
    assert all(record["cleanup"].values())
    assert (
        len(
            json.loads(
                (
                    tmp_path / "runs" / record["start_id"] / "request-results.json"
                ).read_text()
            )["requests"]
        )
        == 5
    )
    assert runner.port_closed("127.0.0.1", port)

    # Reuse real fixture HTTP bytes and dispatch times for source-owned metric replay.
    import jsonschema

    raw = json.loads(
        (tmp_path / "runs" / record["start_id"] / "raw-measurement.json").read_bytes()
    )
    raw["launch_definition"]["environment"]["ECPA_H4_SOURCE_OWNED_PAIR"] = "1"
    begin = raw["startup_start_ns"]
    raw["entry_release_ns"] = raw["ready_ns"] + 1
    raw["startup_phases"] = dict.fromkeys((*runner.PHASES, "worker_loading"))
    raw["startup_phases"]["worker_loading"] = {
        "start_ns": begin + 10,
        "end_ns": begin + 30,
    }
    jsonschema.Draft7Validator(
        json.loads((SCRIPT_DIR / "h4-raw-artifact.schema.json").read_bytes())
    ).validate(raw)
    metrics = runner._recompute_h4_metrics(record, raw, campaign)
    assert metrics["startup_phases_ms"]["worker_loading"] == 20 / 1e6
    assert metrics["startup_phases_ms"]["discovery"] is None
    assert metrics["entry_release_ms"] > metrics["startup_phases_ms"]["total"]
    assert metrics["gate_open_ms"] is None
    jsonschema.Draft7Validator(
        json.loads((SCRIPT_DIR / "record.schema.json").read_bytes())
    ).validate(dict(record, metrics=metrics))


def test_frozen_environment_unsets_inherited_device_mapping(monkeypatch):
    runner = load_runner()
    monkeypatch.setenv("ASCEND_RT_VISIBLE_DEVICES", "3,6")
    definition = {
        "environment": {"H4_ARM": "ecpa"},
        "unset_environment": ["ASCEND_RT_VISIBLE_DEVICES"],
    }
    env = runner.arm_environment(definition)
    assert "ASCEND_RT_VISIBLE_DEVICES" not in env
    assert env["H4_ARM"] == "ecpa"
    definition["environment"]["ASCEND_RT_VISIBLE_DEVICES"] = "3,6"
    with pytest.raises(ValueError, match="both assigned and unset"):
        runner.arm_environment(definition)


def test_http_error_status_and_exact_body_are_retained(monkeypatch):
    import io
    import urllib.error

    runner = load_runner()
    body = b'{"error":"worker missing"}'

    def rejected(*args, **kwargs):
        raise urllib.error.HTTPError(
            "http://fixture", 503, "Unavailable", {}, io.BytesIO(body)
        )

    monkeypatch.setattr(runner.urllib.request, "urlopen", rejected)
    result = runner.request_once("http://fixture", b"{}", 1, "req", "measured")
    assert result["status_code"] == 503
    assert result["output_tokens"] == 0
    assert result["response_nonempty"] is False
    assert runner.h4_response_summary(result["http_response"])["status_code"] == 503
    import base64

    assert base64.b64decode(result["http_response"]["body_base64"]) == body
    assert result["error"].startswith("HTTPError:")


def test_transport_failure_is_retained_without_an_http_response(monkeypatch):
    runner = load_runner()

    def disconnected(*args, **kwargs):
        raise TimeoutError("fixture timeout")

    monkeypatch.setattr(runner.urllib.request, "urlopen", disconnected)
    result = runner.request_once("http://fixture", b"{}", 1, "req", "measured")
    assert result["status_code"] == 0
    assert result["http_response"] is None
    assert result["error"] == "TimeoutError: fixture timeout"


def raw_source_bound_cli_fixture(tmp_path, monkeypatch):
    """Small typed source fixture only; no remote admission or product launch."""
    runner = load_runner()
    source = runner.source_provenance
    campaign_path = campaign_file(tmp_path)
    value = json.loads(campaign_path.read_bytes())
    subjects = source.subjects(value["fixed_identity"])
    repositories = {
        "manager": source.MANAGER,
        "host": source.HOST,
        "accelerator": "fixture/accelerator",
        "plugin:fixture": "fixture/plugin",
    }
    policy = {
        "schema": source.POLICY,
        "components": {
            role: {
                "repository": repositories[role],
                "requirement": "merged-main"
                if role in {"manager", "host"}
                else "published-commit",
            }
            for role in subjects
        },
    }
    value["source_provenance_policy"] = policy
    campaign_path.write_text(json.dumps(value) + "\n")
    campaign = runner.load_h4_campaign(campaign_path)
    launch = launch_spec()
    raw = (json.dumps(launch, indent=2, sort_keys=True) + "\n").encode()
    launch_path = tmp_path / "launch.json"
    launch_path.write_bytes(raw)
    receipt = exact_receipt(runner, campaign, launch)
    receipt["launch_spec_sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    observation = {
        "schema": source.OBSERVATION,
        "policy_sha256": source.digest(source.canonical(policy)),
        "subjects": subjects,
        "identity_verified": True,
        "components": {
            role: {
                "role": role,
                "repository": repositories[role],
                "remote": "https://github.com/" + repositories[role] + ".git",
                "requested_commit": commit,
                "remote_commit": commit,
                "tree": "e" * 40,
                "clean_checkout": True,
                "requirement": policy["components"][role]["requirement"],
                "main_commit": commit if role in {"manager", "host"} else None,
                "merged_to_main": True if role in {"manager", "host"} else None,
            }
            for role, commit in subjects.items()
        },
    }
    binding = {
        name: source.digest((SCRIPT_DIR / name).read_bytes())
        for name in (
            "source_provenance.py",
            "h4_registration.py",
            "h4-deployment-receipt-v2.schema.json",
        )
    }
    receipt = source.upgrade_receipt(receipt, campaign, observation, binding)
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt) + "\n")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT_DIR / "run_h4.py"),
            "--campaign",
            str(campaign_path),
            "--deployment-receipt",
            str(receipt_path),
            "--launch-spec",
            str(launch_path),
            "--output-root",
            str(tmp_path / "never-launched"),
            "--validate-only",
        ],
    )

    def forbidden(*args, **kwargs):
        pytest.fail("validate-only must not launch any product")

    monkeypatch.setattr(runner, "execute_start", forbidden)
    return runner, launch_path, receipt


def test_actual_main_validate_only_accepts_exact_registered_raw_bytes(
    tmp_path, monkeypatch, capsys
):
    runner, launch_path, receipt = raw_source_bound_cli_fixture(tmp_path, monkeypatch)
    assert runner._digest_bytes(launch_path) == receipt["launch_spec_sha256"]
    assert runner.main() == 0
    assert json.loads(capsys.readouterr().out) == {"status": "validated", "starts": 9}
    assert not (tmp_path / "never-launched").exists()


def test_actual_main_rejects_changed_raw_spacing_with_identical_json(
    tmp_path, monkeypatch
):
    runner, launch_path, _ = raw_source_bound_cli_fixture(tmp_path, monkeypatch)
    original = json.loads(launch_path.read_bytes())
    launch_path.write_bytes(json.dumps(original, separators=(",", ":")).encode())
    assert json.loads(launch_path.read_bytes()) == original
    with pytest.raises(
        ValueError, match="launch spec digest differs from registered bytes"
    ):
        runner.main()


def test_actual_main_still_rejects_unregistered_arm(tmp_path, monkeypatch):
    runner, launch_path, _ = raw_source_bound_cli_fixture(tmp_path, monkeypatch)
    launch = json.loads(launch_path.read_bytes())
    launch["arms"]["ecpa"]["environment"]["UNREGISTERED"] = "1"
    launch_path.write_text(json.dumps(launch))
    with pytest.raises(
        ValueError, match="ecpa launch spec differs from registered command"
    ):
        runner.main()


@pytest.mark.parametrize("cleanup", [["true"], ["/absent-h4-fixture"]])
def test_failed_qualification_has_no_product_or_http_timestamp(tmp_path, cleanup):
    import jsonschema

    runner = load_runner()
    campaign = runner.load_h4_campaign(campaign_file(tmp_path))
    launch = launch_spec()
    arm = "ecpa"
    definition = launch["arms"][arm]
    definition["environment"]["ECPA_H4_SOURCE_OWNED_PAIR"] = "1"
    definition["phase_commands"] = {"planning": [["false"]]}
    launch["device_cleanup_command"] = cleanup
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(exact_receipt(runner, campaign, launch)))
    record = runner.execute_start(
        campaign, receipt_path, launch, tmp_path / "runs", 1, arm
    )
    assert record["status"] == "failed" and record["failure"]["phase"] == "planning"
    assert record["cleanup"]["devices_reclaimed"] == (cleanup == ["true"])
    assert record["metrics"] == {}
    path = tmp_path / "runs" / record["start_id"] / "raw-measurement.json"
    raw = json.loads(path.read_bytes())
    assert raw["startup_start_ns"] is raw["ready_ns"] is None
    assert (
        raw["resources"]["process_messages"]
        is raw["resources"]["evidence_bytes"]
        is None
    )
    assert "entry_release_ns" not in raw
    assert all(v is None for v in raw["startup_phases"].values())
    jsonschema.Draft7Validator(
        json.loads((SCRIPT_DIR / "h4-raw-artifact.schema.json").read_bytes())
    ).validate(raw)


def test_start_evidence_uses_only_own_final_snapshot(tmp_path):
    runner = load_runner()
    guards = []
    for repetition in (1, 2, 3):
        run = tmp_path / f"cell-r{repetition}-ecpa"
        folder = run / "activation"
        folder.mkdir(parents=True)
        payload = b'{"label":"\xc3\xa9"}\n' * repetition
        final = folder / "final-Host-byte-snapshot.jsonl"
        final.write_bytes(payload)
        (folder / "ready-Host-byte-snapshot.jsonl").write_bytes(payload[:15])
        digest = hashlib.sha256(payload).hexdigest()
        guard = dict(
            passed=True,
            final_original_journal=dict(
                byte_exact_snapshot=dict(path=str(final), sha256=digest),
                original_identity=dict(size=len(payload)),
                original_sha256=digest,
            ),
        )
        receipt = folder / "activation-guard-receipt.json"
        receipt.write_text(json.dumps(guard))
        guards.append(guard)
        assert runner.start_evidence_counts(run) == (repetition, len(payload))
    receipt.write_text(json.dumps(guards[0]))
    with pytest.raises(ValueError, match="another start"):
        runner.start_evidence_counts(run)
    receipt.write_text(json.dumps(guards[-1]))
    final.unlink()
    with pytest.raises(ValueError):
        runner.start_evidence_counts(run)


@pytest.mark.parametrize("raw", [b"", b"{} ", b"{}\n\n", b" \n"])
def test_unusable_journal_cannot_become_zero(tmp_path, raw):
    runner = load_runner()
    folder = tmp_path / "activation"
    folder.mkdir()
    path = folder / "final-Host-byte-snapshot.jsonl"
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    guard = dict(
        passed=True,
        final_original_journal=dict(
            byte_exact_snapshot=dict(path=str(path), sha256=digest),
            original_identity=dict(size=len(raw)),
            original_sha256=digest,
        ),
    )
    (folder / "activation-guard-receipt.json").write_text(json.dumps(guard))
    with pytest.raises(ValueError, match="incomplete"):
        runner.start_evidence_counts(tmp_path)
