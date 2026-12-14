import json
from pathlib import Path

import pytest

from vllm_hust_ext.config import (
    CapabilityDeclaration,
    ExtensionConfig,
    UserConfig,
    load_config,
    save_config,
)


def test_config_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    expected = UserConfig(
        {"org.vllm-hust.bidkv": ExtensionConfig(True, {"utility_strategy": "bidkv"})}
    )
    save_config(expected, path)
    assert load_config(path) == expected


def test_missing_config_is_empty(tmp_path: Path) -> None:
    assert load_config(tmp_path / "missing.json") == UserConfig()


def test_schema_v1_enablement_is_migrated_in_memory(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text(
        '{"schema_version":1,"enabled":["org.vllm-hust.bidkv"]}',
        encoding="utf-8",
    )

    config = load_config(path)

    assert config.extension("org.vllm-hust.bidkv").enabled is True


def test_without_extension_removes_stored_intent() -> None:
    config = UserConfig(
        {
            "org.vllm-hust.bidkv": ExtensionConfig(
                True, {"victim_selector_plugin": "bidkv"}
            )
        }
    )

    forgotten = config.without_extension("org.vllm-hust.bidkv")

    assert forgotten.extensions == {}
    assert config.extension("org.vllm-hust.bidkv").enabled is True


@pytest.mark.parametrize("schema", [1, 2])
def test_declaration_survives_migration_and_extension_edits(tmp_path, schema):
    path = tmp_path / "config.json"
    name = str(tmp_path / "bound.json")
    path.write_text(
        json.dumps(
            {
                "schema_version": schema,
                "capability_declaration": {"path": name, "sha256": "a" * 64},
            }
        )
    )
    config = load_config(path).with_extension("test", ExtensionConfig(True))
    assert config.capability_declaration == CapabilityDeclaration(name, "a" * 64)
    save_config(config.without_extension("test"), path)
    assert load_config(path) == UserConfig({}, config.capability_declaration)


@pytest.mark.parametrize(
    "update",
    [
        None,
        {"path": "relative"},
        {"sha256": "A" * 64},
        {"sha256": 3},
        {"sha256": ""},
        {"other": "value"},
        {"path": False},
    ],
)
def test_invalid_declaration_config_rejected(tmp_path, update):
    path = tmp_path / "config.json"
    binding = {"path": str(tmp_path / "x"), "sha256": "a" * 64}
    path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "capability_declaration": (binding | update)
                if update is not None
                else None,
            }
        )
    )
    with pytest.raises(ValueError, match="capability_declaration"):
        load_config(path)
