"""Qualification over exact retained sources and disposable Runtime records."""
import asyncio
from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
from time import time_ns
from uuid import uuid4

import pytest

from process_runtime.application import Runtime
from process_runtime.authority import LocalDevUntrustedVerifier, local_dev_envelope
from process_runtime.domain import DomainError, Snapshot
from process_runtime.sqlite_store import SQLiteStore
from process_runtime_client import command_envelope

from frank_executor.anima_inputs import (
    AnimaClaimInputReader,
    COMMON_PROVIDER_INPUTS,
    HistoricalAnimaBindings,
    LATER_ADAPTER_STEPS,
    inspect_retained_intake,
)
from frank_executor.journal import Journal
from frank_executor.model import Actor, Binding, Rejected, canonical, decode_json, digest, work_packet
from frank_review_adapter.local_ports import RuntimeArtifacts, RuntimeClaims


@pytest.fixture
def retained():
    configured = os.environ.get("ANIMA_QUALIFICATION_SOURCE_DIR")
    root = Path(configured) if configured else Path(__file__).resolve().parents[2] / "source-fixture"
    filenames = ("brand-package-skill.md", "zenith.anima.brand-package.json",
                 "zenith.anima.brand-package.compiled.json", "intake-request.fixture.json")
    if not all((root / name).is_file() for name in filenames):
        pytest.skip("Exact retained Anima source fixture was not selected")
    return tuple((root / name).read_bytes() for name in filenames)


def test_existing_graph_keeps_every_old_edge_and_fills_six_adapter_input_contracts(retained):
    contract = HistoricalAnimaBindings(*retained[:3])
    original = decode_json(retained[1])
    candidate = {step["step_id"]: step for step in contract.draft["steps"]}
    assert contract.compilation_hash == "e92f4fd9da424334fe927090675ed0d3553ebd669bbe337cfad471b394f44290"
    added = prior = 0
    for step in original["steps"]:
        revised = candidate[step["step_id"]]
        if step["step_id"] not in LATER_ADAPTER_STEPS:
            assert revised == step
            continue
        assert {key: value for key, value in revised.items() if key not in {"inputs", "bindings"}} == {
            key: value for key, value in step.items() if key not in {"inputs", "bindings"}
        }
        for name, value in step["bindings"].items():
            assert revised["bindings"][name] == value
            assert revised["inputs"][name] == step["inputs"][name]
            prior += value["source"] == "step_output"
        for name in COMMON_PROVIDER_INPUTS:
            assert revised["bindings"][name] == {"name": name, "source": "run_input"}
            assert revised["inputs"][name] == original["inputs"][name]
        added += len(revised["inputs"]) - len(step["inputs"])
    assert (added, prior) == (14, 14)


@pytest.mark.parametrize("source_index", [0, 1, 2])
def test_original_source_substitution_denies_before_binding_derivation(retained, source_index):
    changed = list(retained[:3])
    changed[source_index] += b"\n"
    with pytest.raises(Rejected, match="source pin"):
        HistoricalAnimaBindings(*changed)


def test_exact_retained_intake_keeps_review_and_reference_disposition_open(retained):
    report = inspect_retained_intake(retained[3])
    assert report["request_id"] == "anima-brand-request-01"
    assert report["brief_revision"] == 3
    assert report["reference_count"] == 0
    assert report["missing_evidence"] == (
        "explicit_no_visual_reference_disposition", "reviewed_brief_readiness_and_pre_build_approval"
    )
    with pytest.raises(Rejected, match="source pin"):
        inspect_retained_intake(retained[3] + b"\n")


class DisposableRuntime:
    """Actual owner contracts with local development authority and no provider."""

    def __init__(self, path):
        self.store = SQLiteStore(path)
        self.runtime = Runtime(self.store, verifier=LocalDevUntrustedVerifier("q1-transport-fixture"),
                               environment="test", allow_local_dev_untrusted=True)
        self.rewrite = lambda operation, result: result

    def evidence(self, value):
        return local_dev_envelope(Snapshot.of(value), now_ms=time_ns() // 1_000_000,
                                  session_id="1" * 32, nonce=uuid4().hex[:24])

    async def execute(self, operation, payload, expected_version, *, request_id=None):
        envelope = command_envelope(operation, request_id=request_id or uuid4().hex,
                                    expected_version=expected_version, payload=payload)
        return self.runtime.execute(envelope, self.evidence(envelope))

    async def query(self, operation, payload):
        envelope = {"schema": "runtime.query.v1", "operation": operation, "payload": payload}
        data = self.runtime.query(envelope, self.evidence(envelope))["data"]
        return self.rewrite(operation, data)


async def claim(gateway, run_id, step_id):
    run = await gateway.query("run.get", {"run_id": run_id})
    selected = next(step for step in run["steps"] if step["step_id"] == step_id)
    payload = {"run_id": run_id, "step_id": step_id, "actor_id": "q1-test-worker", "lease_ms": 120000}
    return (await gateway.execute("executor.claim", payload, selected["version"]))["result"]


def test_five_active_historical_steps_verify_real_runtime_receipts_and_human_gate_blocks_packaging(
    tmp_path, retained,
):
    contract = HistoricalAnimaBindings(*retained[:3])
    request = decode_json(retained[3])
    gateway = DisposableRuntime(tmp_path / "runtime.db")
    journal = Journal(tmp_path / "frank.db")
    actor = Actor("q1-test-worker", "q1-fixture", (), (), "q1-inspection")
    claims = RuntimeClaims(gateway, journal, actor_id=actor.actor_id,
                           integration_id=actor.integration_id, route=actor.route)
    inspector = AnimaClaimInputReader(contract, claims)
    artifacts = RuntimeArtifacts(gateway)
    run_id = "q1-transport-fixture"
    inspected = {}

    async def exercise():
        draft = contract.draft
        by_id = {step["step_id"]: step for step in contract.compiled["steps"]}
        await gateway.execute("process.draft.put", {"draft": draft, "provenance": {
            "source_id": "q1-transport-fixture", "media_type": "application/json",
            "content_hash": digest(draft), "parser": "explicit-json-v1", "uncertainties": [],
        }}, None)
        published = await gateway.execute("process.publish", {"process_id": draft["process_id"],
            "draft_revision": 1, "version_id": "q1-historical-binding-fixture"}, 1)
        automated = [spec for spec in by_id.values() if spec["step_id"] != "human-approval"]
        await gateway.execute("actor.register", {"actor_id": actor.actor_id,
            "capabilities": sorted({value for spec in automated for value in spec["capabilities"]}),
            "resources": sorted({value for spec in automated for value in spec["resources"]}),
        }, None)
        brief = await artifacts.write(canonical(request["brief"]), "application/json")
        reference = await artifacts.write(canonical({"schema": "service.reference-manifest.v2",
                                                    "references": request["references"]}), "application/json")
        inputs = {"organization_name": request["brief"]["values"]["organization_name"],
                  "reviewed_brief": brief, "reference_manifest": reference}
        await gateway.execute("run.create", {"run_id": run_id, "pin": published["result"]["pin"],
                                             "inputs": inputs}, None)
        # Transport-only records exercise real Attempt/Output/Receipt bindings. Each
        # artifact is marked and contains no brand work or review decision.
        for step_id in contract.compiled["topological_order"]:
            if step_id in ("human-approval", "package-deliverables"):
                continue
            spec = by_id[step_id]
            attempt = await claim(gateway, run_id, step_id)
            binding = Binding(**{field: attempt[field] for field in ("run_id", "step_id", "attempt_id", "fence")})
            if step_id in LATER_ADAPTER_STEPS:
                assert all(attempt["inputs"][name] == inputs[name] for name in COMMON_PROVIDER_INPUTS)
                work = work_packet(binding, actor, effect_id="fixture-" + step_id,
                                   operation=spec["capabilities"][0], scope="q1-transport-fixture",
                                   inputs=attempt["inputs"], output_types=attempt["output_types"])
                journal.delivery("fixture-" + step_id, work)
                assert journal.begin_dispatch("fixture-" + step_id)
                result = await inspector.inspect(work)
                inspected[step_id] = result
                assert result["attachments"] == ()
                expected = {name for name, source in spec["bindings"].items() if source["source"] == "step_output"}
                assert set(result["prior_outputs"]) == expected
                for name, source in result["prior_outputs"].items():
                    assert source["value"] == attempt["inputs"][name]
                    assert source["source_step_id"] == spec["bindings"][name]["step_id"]
                    assert source["source_output"] == spec["bindings"][name]["name"]
                    assert source["content_utf8"].startswith("Disposable Q1 transport fixture")
                    assert sha256(source["content_utf8"].encode()).hexdigest() == source["value"]["content_hash"]
                if step_id == "research-market":
                    def wrong_receipt(operation, result):
                        return {**result, "fence": result["fence"] + 1} if operation == "receipt.get" else result
                    gateway.rewrite = wrong_receipt
                    with pytest.raises(Rejected, match="failed Runtime receipt verification"):
                        await inspector.inspect(work)
                    prior_output_observed = False

                    def changed_prior_step(operation, result):
                        nonlocal prior_output_observed
                        if operation == "output.get":
                            prior_output_observed = True
                        if prior_output_observed and operation == "run.get":
                            result = deepcopy(result)
                            prior = next(row for row in result["steps"] if row["step_id"] == "qualify-intake")
                            prior["fence"] += 1
                        return result

                    gateway.rewrite = changed_prior_step
                    with pytest.raises(Rejected, match="claim changed while reading prior outputs"):
                        await inspector.inspect(work)
                    gateway.rewrite = lambda operation, result: result
            outputs = {name: await artifacts.write(f"Disposable Q1 transport fixture: {name}".encode(), "text/plain")
                       for name in spec["outputs"]}
            await gateway.execute("executor.complete", {**binding.json(), "outputs": outputs}, attempt["step_version"])

        with pytest.raises(DomainError) as blocked:
            await claim(gateway, run_id, "package-deliverables")
        assert blocked.value.code == "not_ready"
        run = await gateway.query("run.get", {"run_id": run_id})
        human = next(row for row in run["steps"] if row["step_id"] == "human-approval")
        assert human["state"] == "ready" and human["attempt_id"] is None

    try:
        asyncio.run(exercise())
    finally:
        gateway.store.close()
    assert set(inspected) == LATER_ADAPTER_STEPS - {"package-deliverables"}
