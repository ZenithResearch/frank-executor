"""Disposable owner and manifest verifier qualification. No native credentials."""
import base64
from copy import deepcopy
from dataclasses import asdict, replace
from pathlib import Path
from uuid import uuid4

import pytest

pytest.importorskip("process_runtime.procedures")

from frank_executor.model import canonical
from frank_executor.procedure_manifest import (
    MANIFEST_KIND, ManifestPin, ProcedureManifestVerifier, TrustedManifestAdapter,
    procedure_manifest_schema, qualify_procedure_files,
)
from process_runtime.application import Runtime
from process_runtime.authority import OPCODES, resource_for as runtime_resource_for
from process_runtime.compiler import compile_draft
from process_runtime.domain import DomainError, Snapshot, sha256
from process_runtime.ports import VerifiedAuthority
from process_runtime.procedure_profile import MANIFEST
from process_runtime.procedures import PROCEDURE_OPCODES, ProcedureApplication
from process_runtime.sqlite_store import SQLiteStore
from process_runtime_client.client import command_envelope
from process_runtime_client.procedure_contract import resource_for


NOW = 1000
WORKER = ManifestPin("fixture-worker", "v1", "1" * 64)
RESOURCE = ManifestPin("fixture.storage", "v1", "2" * 64)
TOOLS = ManifestPin("fixture-reader", "v1", "3" * 64)
SKILLS = ManifestPin("fixture-review", "v1", "4" * 64)
REVIEW = ManifestPin("fixture-criteria", "v1", "5" * 64)


class FixtureAuthority:
    def verify(self, *, envelope, command, now_ms):
        value = command.value
        operation = value["operation"]
        if value["schema"] == "runtime.command.v1":
            return VerifiedAuthority(
                "fixture-operator", "fixture-key", "runtime://receiver-local", operation,
                runtime_resource_for(command), command.digest, now_ms, now_ms + 10000,
                "1" * 32, OPCODES[operation], uuid4().hex[:24], "a" * 64, "local_dev_untrusted",
            )
        return VerifiedAuthority(
            "fixture-operator", "fixture-key", "runtime://receiver-local", operation,
            resource_for(value), command.digest, NOW, NOW + 10000, "1" * 32,
            PROCEDURE_OPCODES[operation], envelope.hex()[:24], "a" * 64,
            "production_verified",
        )


def file_input(name, raw):
    return {"name": name, "media_type": "text/plain", "content_base64": base64.b64encode(raw).decode()}


def approved_adapter(**changes):
    adapter = TrustedManifestAdapter(WORKER, frozenset({"fixture.capture", "fixture.review"}),
                                     frozenset({"reviewer"}), frozenset({TOOLS}), frozenset({SKILLS}),
                                     frozenset({RESOURCE}), frozenset({REVIEW}))
    return replace(adapter, **changes)


def executable():
    def step(step_id, capability, depends_on):
        names = ("manifest", "second-artifact")
        return {"step_id": step_id, "depends_on": depends_on, "capabilities": [capability],
                "resources": [RESOURCE.id], "inputs": {name: {"kind": "artifact"} for name in names},
                "bindings": {name: {"source": "run_input", "name": name} for name in names},
                "outputs": {"done": {"kind": "boolean"}}, "max_attempts": 1}
    return {"schema": "process.draft.v1", "process_id": "fixture-procedure",
            "inputs": {name: {"kind": "artifact"} for name in ("manifest", "second-artifact")},
            "steps": [step("capture", "fixture.capture", []), step("review", "fixture.review", ["capture"])]}


@pytest.fixture
def procedure(tmp_path):
    root = Path(tmp_path)
    store = SQLiteStore(root / "runtime.db", identity_mode="required")
    with store.transaction() as tx:
        current = tx.store_info("test")
    expected = {key: current[key] for key in ("store_id", "dataset_epoch", "activation_id")}
    store.install_procedures(expected_store=expected)
    runtime = Runtime(store, verifier=FixtureAuthority(), environment="test", allow_local_dev_untrusted=True, clock=lambda: NOW)
    owner = ProcedureApplication(store, verifier=FixtureAuthority(), clock=lambda: NOW)

    def message(operation, payload, *, command):
        return {"schema": "procedure.command.v1" if command else "procedure.query.v1",
                "operation": operation, "request_id": str(uuid4()), "expected_store": expected,
                "namespace": "fixture", "payload": payload}

    def command(operation, payload):
        return owner.execute(message(operation, payload, command=True), uuid4().bytes)["result"]

    try:
        imported = command("procedure.source.import", {
            "procedure_id": "fixture", "semantic_content": {
                "id": "urn:test:procedure:fixture", "version": "first",
                "applicability": ["urn:test:review"], "inputSchema": {"type": "object"},
                "outcomes": True, "schemaDialect": "https://json-schema.org/draft/2020-12/schema",
                "rules": ["Retain the synthetic observations."],
                "actions": [{"operation": "urn:test:review", "meaning": "Verify the fixture records."}],
            }, "originals": [file_input("archive", b"Exact archived bytes\r\n")], "asserted_original_author": None,
            "instructions": [{**file_input("notes", b"Compare available notes."), "role": "reviewer",
                              "step_ids": ["review"], "resource_requirements": [RESOURCE.id]}],
        })
        retained = command("procedure.source.reconcile", {"procedure_id": "fixture",
                            "source_ref": imported["source_ref"], "coverage": "Exact disposable fixture evidence."})
        target = {"procedure_id": "fixture", "source_ref": retained["source_ref"]}
        source = owner.query(message("procedure.source.get", target, command=False), uuid4().bytes)["data"]["source"]
        reads = []

        def file_bytes(ref):
            reads.append(ref)
            response = owner.query(message("procedure.file.get", {**target, "artifact": ref}, command=False), uuid4().bytes)
            assert response["data"]["artifact"] == ref
            return base64.b64decode(response["data"]["content_base64"], validate=True)

        files = qualify_procedure_files(source, retained["source_ref"], file_bytes)
        draft = executable()
        compiled = compile_draft(draft).snapshot.value
        pin = {"process_id": draft["process_id"], "process_version": "fixture-v1",
               "compilation_hash": Snapshot.of(compiled).digest}
        manifest = {"schema": MANIFEST_KIND, "source_ref": retained["source_ref"], "source_files": files.references,
                    "pin": pin, "manifest_input": "manifest", "steps": [
            {"step_id": step_id, "adapter_id": "fixture-adapter", "worker": asdict(WORKER),
             "resources": [asdict(RESOURCE)], "tools": [asdict(TOOLS)], "skills": [asdict(SKILLS)],
             "reviews": [asdict(REVIEW)], "instruction_files": [ref["artifact"] for ref in source["instruction_refs"]
                                                                if step_id in ref["step_ids"]]}
            for step_id in ("capture", "review")
        ]}
        yield {"owner": owner, "runtime": runtime, "message": message, "files": files, "file_bytes": file_bytes,
               "reads": reads, "source": source, "source_ref": retained["source_ref"], "draft": draft,
               "compiled": compiled, "pin": pin, "manifest": manifest, "target": target}
    finally:
        store.close()


def verifier(fixture, *, raw=None, scope=None):
    raw = canonical(fixture["manifest"]) if raw is None else raw
    return ProcedureManifestVerifier(reviewed_manifest_sha256=sha256(raw), source_files=fixture["files"],
                                     adapters={"fixture-adapter": scope or approved_adapter()})


def qualify(fixture, candidate, *, scope=None, **changes):
    raw = canonical(candidate)
    kwargs = {key: fixture[key] for key in ("source", "source_ref", "compiled", "pin")}
    return verifier(fixture, raw=raw, scope=scope)(raw=raw, **(kwargs | changes))


def test_exact_file_closure_and_reviewed_bytes_are_verified_without_reader_reentry(procedure):
    p = procedure
    files = p["files"].references
    assert len(files) == 4  # original, instruction, rendered SOP and reconciliation evidence
    assert len(p["reads"]) == 5  # includes the exact JSON-LD source revision
    assert {ref["revisionId"] for ref in p["reads"]} == {p["source_ref"]["revisionId"], *(ref["revisionId"] for ref in files)}
    ready = qualify(p, p["manifest"])
    assert ready == {"schema_ref": {"id": procedure_manifest_schema()["$id"],
                                    "sha256": sha256(canonical(procedure_manifest_schema()))},
                     "step_ids": ("capture", "review"), "manifest_input": "manifest"}
    assert len(p["reads"]) == 5
    with pytest.raises(DomainError) as error:
        p3 = verifier(p)
        p3(raw=canonical(p["manifest"])+b"\n", source=p["source"], source_ref=p["source_ref"], compiled=p["compiled"], pin=p["pin"])
    assert error.value.code == "forbidden"


@pytest.mark.parametrize("raw", [b'\xff', b'{"schema":1,"schema":2}', b'{"private-marker":true}'])
def test_reviewed_malformed_manifest_denies_with_safe_runtime_error(procedure, raw):
    p = procedure
    with pytest.raises(DomainError) as error:
        verifier(p, raw=raw)(raw=raw, **{key: p[key] for key in ("source", "source_ref", "compiled", "pin")})
    assert error.value.code == "incompatible_version"
    assert "private-marker" not in str(error.value)


@pytest.mark.parametrize("changed", ["source_ref", "source_files", "instruction_files", "step_ids", "compiled", "pin"])
def test_forged_source_and_compilation_bindings_deny_even_with_reviewed_raw_digest(procedure, changed):
    p = procedure
    candidate = deepcopy(p["manifest"])
    overrides = {}
    if changed == "source_ref": candidate["source_ref"]["sha256"] = "a" * 64
    if changed == "source_files": candidate["source_files"].pop()
    if changed == "instruction_files": candidate["steps"][1]["instruction_files"] = []
    if changed == "step_ids": candidate["steps"].pop()
    if changed == "compiled": overrides["compiled"] = {**p["compiled"], "title": "unreviewed change"}
    if changed == "pin": candidate["pin"]["process_version"] = "unreviewed-version"
    with pytest.raises(DomainError) as error:
        qualify(p, candidate, **overrides)
    assert error.value.code == "incompatible_version"


@pytest.mark.parametrize("kind", ["worker", "tools", "skills", "resources", "reviews", "roles", "capabilities", "adapter"])
def test_unqualified_adapter_pin_or_unsupported_seat_fails_closed(procedure, kind):
    p = procedure
    candidate = deepcopy(p["manifest"])
    step = candidate["steps"][1]
    scope = approved_adapter()
    if kind == "adapter": step["adapter_id"] = "unconfigured-provider"
    if kind == "roles": scope = approved_adapter(roles=frozenset())
    if kind == "capabilities": scope = approved_adapter(capabilities=frozenset({"fixture.capture"}))
    if kind == "worker": step[kind]["sha256"] = "a" * 64
    if kind in ("tools", "skills", "resources", "reviews"): step[kind][0]["sha256"] = "a" * 64
    with pytest.raises(DomainError) as error:
        qualify(p, candidate, scope=scope)
    assert error.value.code == "not_ready"


def test_attachment_substitution_rejected_before_manifest_qualification(procedure):
    p = procedure
    original = p["source"]["imported_document_refs"][0]["artifact"]

    def tampered(ref):
        raw = p["file_bytes"](ref)
        return raw.replace(b"Exact", b"Other") if ref == original else raw

    with pytest.raises(DomainError) as error:
        qualify_procedure_files(p["source"], p["source_ref"], tampered)
    assert error.value.code == "incompatible_version"


def test_runtime_publication_binds_exact_manifest_input_and_recovers_the_original_result(procedure):
    p = procedure
    draft, owner, runtime = p["draft"], p["owner"], p["runtime"]
    definition_hash = Snapshot.of(draft).digest

    def runtime_command(operation, payload):
        return runtime.execute(command_envelope(operation, request_id=str(uuid4()), expected_version=None, payload=payload))

    runtime_command("process.draft.put", {"draft": draft, "provenance": {
        "source_id": "fixture", "media_type": "application/json", "content_hash": definition_hash,
        "parser": "explicit-json-v1", "uncertainties": [],
    }})
    raw = canonical(p["manifest"])
    ref = {"content_hash": sha256(raw), "byte_length": len(raw), "media_type": MANIFEST}
    runtime_command("artifact.put", {"artifact": ref, "content_base64": base64.b64encode(raw).decode()})
    owner.manifest_verifier = verifier(p)
    payload = {**p["target"], "pin": p["pin"], "draft_revision": 1, "expected_process_version": 1,
               "draft_sha256": definition_hash, "manifest": ref, "manifest_input": "manifest"}
    wrong = p["message"]("procedure.publish", {**payload, "manifest_input": "second-artifact"}, command=True)
    with pytest.raises(DomainError) as error:
        owner.execute(wrong, uuid4().bytes)
    assert error.value.code == "incompatible_version"
    command = p["message"]("procedure.publish", payload, command=True)
    original = owner.execute(command, uuid4().bytes)
    recovered = owner.execute(command, uuid4().bytes)
    assert recovered == {**original, "duplicate": True}
    binding = original["result"]["binding"]
    assert binding["manifest_input"] == "manifest"
    assert binding["manifest"] == ref
    assert binding["pin"] == p["pin"]
