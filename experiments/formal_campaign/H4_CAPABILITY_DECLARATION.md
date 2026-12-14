# Default vLLM Host capability declarations

Manager `run` and `run --dry-run` require a pinned Host declaration by default
when a vLLM bundle is enabled. Manager checks the previously verified registry
without importing vLLM. The Host still starts in its own process. The startup
deadline, compatibility checks and campaign protocol are unchanged. Runs with
no enabled vLLM bundle need no binding.

## Build and bind

The static extractor supports only Host revision
`f67ad57c854940a90ddfa82a4a984bb6ce2ff923`. Review the four source digests
and getter semantics before supporting a different revision. Do not use static
extraction for a registry whose values depend on runtime state.

Use an independently verified wheel and lowercase SHA-256 hex pins. Run bind
in the exact Python installation and environment used for launch. Use fresh
output paths. Each command prints the digest of its output. Record each pin
in the trusted deployment manifest and verify it independently before use.

```sh
unset ECPA_EXPERIMENT_CAPABILITY_FILE ECPA_EXPERIMENT_CAPABILITY_SHA256
REV=f67ad57c854940a90ddfa82a4a984bb6ce2ff923
python -m vllm_hust_ext.capability_build build registry.json \
  --host-wheel "$WHEEL" --wheel-sha256 "$WHEEL_SHA" --host-revision "$REV"
python -m vllm_hust_ext.capability_build bind bound.json \
  --host-wheel "$WHEEL" --wheel-sha256 "$WHEEL_SHA" --host-revision "$REV" \
  --artifact registry.json --artifact-sha256 "$REGISTRY_SHA"
```

Include this top-level member in the trusted Manager configuration selected
by `VLLM_HUST_EXT_CONFIG` or the normal user config path. Keep the existing
extensions. Replace both placeholders from your verified deployment manifest.

```json
{
  "capability_declaration": {
    "path": "/absolute/canonical/path/to/bound.json",
    "sha256": "<independently verified lowercase 64-digit bound digest>"
  }
}
```

Protect the config and its selection separately from the declaration. H4
must pin the updated Manager config in the activation spec. Keep declaration
variables out of the shared three-arm environment when using this config.
Launch normally with `vllm-hust-ext run -- vllm serve MODEL`. Each launch
rechecks the declaration and installation, then shares one validated snapshot
across bundle checks. A missing, stale or invalid binding stops the launch.

Existing trusted launchers can still supply both
`ECPA_EXPERIMENT_CAPABILITY_FILE` and `ECPA_EXPERIMENT_CAPABILITY_SHA256`.
If both sources are present they must match exactly. Manager strips these two
variables before launching its child. Standalone status and check use the
binding when configured and otherwise retain the live probe.

For a Host without a declaration, use an unbound configuration, unset both
variables and explicitly run
`vllm-hust-ext run --dynamic-capabilities -- vllm serve MODEL`. This mode
conflicts with any supplied binding. Never use it to bypass a failed check
in a frozen deployment.

## Trust and verification

Keep the interpreter, dependencies and installation immutable. The digest
cannot establish authenticity if an actor can replace both the file and its
pin. Preserve the independent source and wheel checks. The installation scan
does not validate bytecode caches, external scripts, import hooks or every
dependency. Recheck the live getter and regenerate bindings after installation,
dependency, environment or search path changes.

Run the focused checks from a checkout with the project test dependencies.

```sh
PYTHONPATH="$PWD/src:$PWD" python -m pytest -q \
  tests/test_capability_build.py tests/test_capability_declaration.py \
  tests/test_launch_optimization.py tests/test_cli.py
```

Before deployment compare the declared snapshot with the real getter on the
same installation. Verify both default and explicit dynamic launches, including missing
and changed inputs. Account for build and bind separately from Manager phases,
worker loading and time to HTTP readiness. This experiment grants no campaign
admission.
