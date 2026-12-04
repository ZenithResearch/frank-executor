"""Disposable Frank proposal, Runtime Procedure HTTP and guarded Service owner tests."""
import base64
from copy import deepcopy
from datetime import UTC, datetime
from threading import Thread
from uuid import uuid4

import pytest

pytest.importorskip("process_runtime_client.procedure")
pytest.importorskip("service_management.guarded_client")

from frank_executor.case_proposal import CaseProposalIntent, assemble_case_proposal
from frank_executor.model import Rejected, UnknownOutcome, canonical
from process_runtime.domain import Snapshot, sha256
from process_runtime.http_api import make_server
from process_runtime.ports import RecordKind
from process_runtime.procedure_profile import MANIFEST
from process_runtime_client.client import command_envelope
from process_runtime_client.procedure import ProcedureClient
from service_management import Service, ServiceError
from service_management.authority import VerifiedCall
from service_management.guarded_admin import setup_apply, setup_plan
from service_management.guarded_client import GuardedClient
from service_management.guarded_contracts import OPERATIONS as GUARDED_OPERATIONS
from service_management.guarded_storage import activation_apply, activation_plan, artifact_scope
from service_management.queries_v2 import ReadScope, ScopedReadVerifier, register_namespace
from service_management.read_client import ReadClient
from service_management.semantic_profile import DIRECTORY_SCHEMA, SOURCE_SCHEMA
from service_management.semantic_repository import SemanticRepository
from service_management.sqlite_store import SQLiteUnitOfWork

from test_procedure_manifest import procedure, verifier  # noqa: F401, fixture imported for reuse


NOW = datetime(2030, 1, 1, tzinfo=UTC)
ENTITY = {"iri": "urn:fixture:quality-reviewer", "type": "zn:Person"}
GENERATED = "case.plan.generated-proposal.publish"


class FixtureServiceAuthority:
    subject = "fixture-operator"

    def verify(self, action, evidence, now):
        if evidence != canonical(action.as_dict()):
            raise ServiceError("forbidden")
        return VerifiedCall(self.subject, "service-management", action.digest, now + 60, "verified_call")


class FixtureRuntimeVersionPort:
    """Resolve only the exact version retained by the disposable Runtime owner."""

    def __init__(self, store, binding):
        self.store, self.expected_store = store, binding

    def describe_store(self, *, request_id):
        return {"request_id": request_id, **self.expected_store}

    def query(self, value):
        assert value["operation"] == "version.get"
        version = self.store.get(RecordKind.PROCESS_VERSION, value["payload"]["process_version"])
        return {"schema": "runtime.query-result.v1", "operation": "version.get", "data": version.value.value}


class FixtureProcedureOriginReader:
    def __init__(self, client):
        self.client = client
        self.queries = []

    def query(self, value, *, subject, case_ref):
        assert subject == "fixture-operator" and case_ref["canonical_id"] == "case-1"
        self.queries.append(value)
        return self.client.query(value)


@pytest.fixture
def published_procedure(procedure):
    p = procedure
    raw = canonical(p["manifest"])
    artifact = {"content_hash": sha256(raw), "byte_length": len(raw), "media_type": MANIFEST}
    draft_hash = Snapshot.of(p["draft"]).digest

    def command(operation, payload):
        envelope = command_envelope(operation, request_id=str(uuid4()), expected_version=None, payload=payload)
        return p["runtime"].execute(envelope)

    command("process.draft.put", {"draft": p["draft"], "provenance": {
        "source_id": "fixture", "media_type": "application/json", "content_hash": draft_hash,
        "parser": "explicit-json-v1", "uncertainties": [],
    }})
    command("artifact.put", {"artifact": artifact, "content_base64": base64.b64encode(raw).decode()})
    check = verifier(p)
    p["owner"].manifest_verifier = check
    payload = {**p["target"], "pin": p["pin"], "draft_revision": 1, "expected_process_version": 1,
               "draft_sha256": draft_hash, "manifest": artifact, "manifest_input": "manifest"}
    original = p["message"]("procedure.publish", payload, command=True)
    published = p["owner"].execute(original, uuid4().bytes)["result"]
    server = make_server(p["runtime"], procedures=p["owner"])
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = ProcedureClient(f"http://127.0.0.1:{server.server_port}", authority=lambda body: uuid4().bytes)
        yield {**p, "client": client, "published": published, "raw": raw, "manifest_verifier": check,
               "runtime_store": original["expected_store"]}
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.fixture
def guarded_owner(tmp_path, published_procedure):
    p = published_procedure
    path = tmp_path / "service.db"
    authority = FixtureServiceAuthority()
    legacy = SQLiteUnitOfWork(path)
    api = Service(legacy, verifier=authority, clock=NOW.timestamp)
    actions = [
        ("request.create", None, {"summary": "Synthetic request"}),
        ("request.qualify", 1, {"qualification": "Within scope"}),
        ("request.accept", 2, {"acceptance": "Accepted"}),
        ("request.convert", 3, {"case_id": "case-1", "obligation": "Review the fixture records"}),
    ]
    for index, (operation, version, payload) in enumerate(actions):
        raw = canonical({"schema": "service.command.v1", "request_id": f"seed-{index}", "operation": operation,
                         "resource": {"kind": "ServiceRequest", "id": "request-1"},
                         "expected_version": version, "payload": payload})
        api.execute(raw, raw)
    identity_plan = tmp_path / "identity.json"
    legacy.identity.plan(identity_plan, iri_assignments=[
        {"kind": "ServiceRequest", "id": "request-1", "iri": "urn:fixture:request:one"},
        {"kind": "Case", "id": "case-1", "iri": "urn:fixture:case:one"},
    ])
    legacy.identity.apply(identity_plan)
    store = SQLiteUnitOfWork(path, identity_mode="required")
    metadata = store.identity.read()
    owner = {key: getattr(metadata, key) for key in ("store_id", "dataset_epoch", "activation_id")}
    logical = {key: owner[key] for key in ("store_id", "dataset_epoch")}
    policy = {"policy_id": "fixture-policy", "revision": 1, "decision_subjects": {authority.subject: ENTITY},
              "max_decision_seconds": 3600, "release_review_requirements": [], "closure_review_requirements": []}
    setup = tmp_path / "guarded.json"
    setup_plan(store, tmp_path / "objects", setup, policy, clock=NOW.timestamp)
    installed = setup_apply(store, setup, clock=NOW.timestamp)
    repository = SemanticRepository(tmp_path / "objects", metadata)
    runtime = FixtureRuntimeVersionPort(p["runtime"].store, p["runtime_store"])
    origin_reader = FixtureProcedureOriginReader(p["client"])
    options = {"procedure_origin_reader": origin_reader} if GENERATED in GUARDED_OPERATIONS else {}
    api = Service(store, verifier=authority, clock=NOW.timestamp, runtime=runtime,
                  semantic_repository=repository, **options)
    activation_apply(api, activation_plan(api, installed["policy_ref"], ["case-1"]))
    register_namespace(store, "fixtures", "request-")
    scope = ReadScope("fixture-reader", ("fixtures",), False,
                      frozenset({"case.handling.inspect", "case.object.read", "command.result.get"}),
                      frozenset({"case.plan.proposal.publish", GENERATED}) & GUARDED_OPERATIONS,
                      store_id=owner["store_id"], dataset_epoch=owner["dataset_epoch"])
    api.read_verifier = ScopedReadVerifier(authority, lambda actor, action, now: scope)

    def read(path, body, evidence):
        assert path == "/v2/queries"
        return api.query_v2(body, evidence)

    def write(path, body, evidence):
        assert path == "/v2/commands"
        return api.execute_v2(body, evidence)

    query = {"schema": "service.query.v2", "request_id": "read-context", "operation": "case.handling.inspect",
             "expected_store": logical, "resource": {"kind": "Case", "id": "case-1"}, "payload": {}}
    reader, writer = ReadClient(read), GuardedClient(write)
    context = reader.query(query, canonical(query))["data"]

    def case_command(operation, request_id, args):
        value = {"schema": "service.command.v2", "request_id": request_id, "operation": operation,
                 "expected_store": logical, "resource": query["resource"], "expected_version": context["case"]["version"],
                 "payload": {"request_version": context["source_request"]["version"], **args}}
        return writer.execute(value, canonical(value))["artifact_ref"]

    # This caller artifact deliberately asserts an unrelated human author. It is
    # usable as a handling source but cannot supply the Procedure publication.
    source = case_command("case.source.publish", "source-ref", {"kind": "sop", "body": {"author": "label only"}})
    manifest = case_command("case.plan.manifest.prepare", "service-manifest", {
        "runtime_store": p["runtime_store"], "pin": p["pin"],
    })
    pin = {"id": SOURCE_SCHEMA, "sha256": repository.profile.schema_hashes[SOURCE_SCHEMA]}

    def create_directory(tx):
        directory = {"directory_id": "qa-directory", "source_refs": [source], "entities": [ENTITY],
                     "roles": [{"role_id": "quality-reviewer", "entities": [ENTITY]}], "routes": [{
                         "route_id": "fixture-review-room", "transport": "matrix", "recipient": ENTITY,
                         "role_id": "quality-reviewer", "destination": "!fixture:example.test", "response_schema": pin,
                     }]}
        ref = repository.publish_artifact(tx._connection, directory, artifact_id="qa-directory",
                                          content_schema=DIRECTORY_SCHEMA, observed_at=NOW.isoformat())
        artifact_scope(tx._connection, ref, "case-1")
        return ref

    directory = store.transact(create_directory)
    return {"context": context, "owner": owner, "query": query, "authority": authority, "api": api, "store": store,
            "reader": reader, "writer": writer, "manifest": manifest, "source": source, "directory": directory,
            "review_schema": pin, "origin_reader": origin_reader}


@pytest.fixture
def selected(published_procedure, guarded_owner):
    p, s = published_procedure, guarded_owner
    directory = s["directory"]
    responsibility = {"entity": ENTITY, "role_id": "quality-reviewer", "source_ref": directory,
                      "route": {"route_id": "fixture-review-room", "transport": "matrix", "source_ref": directory}}

    def node(id, kind, recipient=None, reviews=()):
        return {"id": id, "label": id.title(), "kind": kind, "instructions": "Handle the fixture record",
                "content_refs": [s["source"]], "responsibility": recipient, "evidence_requirements": [],
                "review_requirement_ids": list(reviews)}

    review = {"requirement_id": "substantive-qa", "description": "Review the retained fixture evidence",
              "reviewer_entities": [ENTITY], "role_source_ref": directory, "evidence_schema": s["review_schema"],
              "max_age_seconds": 600, "node_ids": ["quality"]}
    graph = {"nodes": [node("intake", "task"), node("quality", "review", responsibility, ["substantive-qa"]),
                       node("notify", "external-event")],
             "edges": [{"id": "review-after-intake", "from": "quality", "to": "intake", "kind": "depends_on"},
                       {"id": "notified-about-review", "from": "notify", "to": "quality", "kind": "references"}]}
    return {"request_id": "original-proposal", "procedure_client": p["client"], "service_reader": s["reader"],
            "service_read_evidence": canonical, "runtime_store": p["runtime_store"], "namespace": "fixture",
            "procedure_id": "fixture", "source_ref": p["source_ref"], "publication_ref": p["published"]["binding_ref"],
            "pin": p["pin"], "manifest_raw": p["raw"], "manifest_verifier": p["manifest_verifier"],
            "service_store": s["owner"], "case_ref": s["context"]["case_ref"],
            "request_ref": s["context"]["source_request_ref"], "service_manifest_ref": s["manifest"],
            "handling": {"instructions": "Retain the observation for review", "inputs": {}, "constraints": [],
                         "source_refs": [s["source"]], "review_requirements": [review], "handling_graph": graph},
            "runtime_inputs": {"second-artifact": {"content_hash": "a" * 64, "byte_length": 1, "media_type": "text/plain"}},
            "runtime_support": [{"node_id": "intake", "step_id": "capture"}, {"node_id": "quality", "step_id": "review"}]}


def test_exact_guarded_proposal_with_original_read_only_recovery(selected, guarded_owner):
    s = guarded_owner
    intent = assemble_case_proposal(**selected)
    command, origin = intent.command(), intent.origin()
    assert command["operation"] == "case.plan.proposal.publish"
    assert set(command["payload"]) == {"request_version", "content"}
    content = command["payload"]["content"]
    assert content["handling_graph"] == selected["handling"]["handling_graph"]
    assert content["review_requirements"] == selected["handling"]["review_requirements"]
    assert content["runtime"]["inputs"]["manifest"] == origin["manifest"]
    assert origin["runtime_support"] == selected["runtime_support"]
    assert origin["source_ref"] == selected["source_ref"]
    assert origin["publication_ref"] == selected["publication_ref"]
    assert origin["command_digest"] == intent.command_digest
    count_before = s["store"].transact(lambda tx: tx.handoff_counts())
    recover = intent.recovery_query("recover-original")
    assert recover["payload"]["command"] == command
    with pytest.raises(UnknownOutcome):
        intent.recover(s["reader"], request_id="recover-original", evidence=canonical(recover))

    class LostReply:
        def __call__(self, path, body, evidence):
            s["writer"].transport(path, body, evidence)
            raise TimeoutError("synthetic response loss")

    with pytest.raises(TimeoutError):
        GuardedClient(LostReply()).execute(command, intent.command_bytes)
    restored = CaseProposalIntent(intent.command_bytes, intent.origin_bytes, intent.command_digest)
    committed = restored.recover(s["reader"], request_id="recover-original", evidence=canonical(recover))
    assert committed == s["writer"].execute(command, intent.command_bytes)
    assert committed["case"]["current_plan_revision_id"] is None and committed["release"] is None
    assert s["store"].transact(lambda tx: tx.handoff_counts()) == count_before
    s["authority"].subject = "different-subject"
    with pytest.raises(UnknownOutcome):
        intent.recover(s["reader"], request_id="recover-original", evidence=canonical(recover))
    with pytest.raises(Rejected, match="Retained proposal bytes"):
        CaseProposalIntent(intent.command_bytes + b"\n", intent.origin_bytes, intent.command_digest)


@pytest.mark.parametrize("change", [
    "source", "publication", "manifest", "input", "request", "support", "route", "service-manifest",
])
def test_denies_substituted_evidence_incompatible_input_and_unresolved_mapping(selected, change):
    args = dict(selected)
    if change == "source":
        args["source_ref"] = {**args["source_ref"], "sha256": "b" * 64}
    if change == "publication":
        args["publication_ref"] = {**args["publication_ref"], "byteLength": 1}
    if change == "manifest":
        args["manifest_raw"] += b"\n"
    if change == "input":
        args["runtime_inputs"] = {"second-artifact": True}
    if change == "request":
        args["request_ref"] = {**args["request_ref"], "canonical_version": 3}
    if change == "support":
        args["runtime_support"] = [{"node_id": "unresolved", "step_id": "capture"}]
    if change == "route":
        args["handling"] = deepcopy(args["handling"])
        args["handling"]["handling_graph"]["nodes"][1]["responsibility"]["route"]["route_id"] = "unbound-room"
    if change == "service-manifest":
        args["service_manifest_ref"] = selected["handling"]["source_refs"][0]
    with pytest.raises(Rejected):
        assemble_case_proposal(**args)


def test_retained_publication_cannot_silently_adopt_a_new_source_head(selected, published_procedure):
    p = published_procedure
    old = p["source"]["instruction_refs"][0]
    instructions = [{"name": old["name"], "media_type": old["artifact"]["mediaType"],
                     "role": old["role"], "step_ids": old["step_ids"],
                     "resource_requirements": old["resource_requirements"],
                     "content_base64": base64.b64encode(b"Revised fixture handling.").decode()}]
    command = p["message"]("procedure.source.revise", {**p["target"],
                             "semantic_content": p["source"]["semantic_content"],
                             "instructions": instructions}, command=True)
    p["owner"].execute(command, uuid4().bytes)
    with pytest.raises(Rejected, match="stale"):
        assemble_case_proposal(**selected)


def test_generated_operation_requires_owner_origin_and_does_not_fall_back(selected, guarded_owner):
    s = guarded_owner
    args = {**selected, "request_id": "generated-proposal", "generated": True}
    if GENERATED not in GUARDED_OPERATIONS:
        with pytest.raises(Rejected, match="lacks the selected proposal operation"):
            assemble_case_proposal(**args)
        return
    generated = assemble_case_proposal(**args)
    command, origin = generated.command(), generated.origin()
    assert command["operation"] == GENERATED
    fields = {"runtime_store", "namespace", "procedure_id", "source_ref", "publication_ref", "pin",
              "manifest", "manifest_input", "manifest_schema_ref"}
    assert command["payload"]["procedure_origin"] == {key: origin[key] for key in fields}
    assert command["payload"]["runtime_support"] == origin["runtime_support"] == selected["runtime_support"]
    substituted_origin = {**origin, "runtime_support": [{"node_id": "intake", "step_id": "review"}]}
    with pytest.raises(Rejected, match="Retained support differs"):
        CaseProposalIntent(generated.command_bytes, canonical(substituted_origin), generated.command_digest)
    recover = generated.recovery_query("recover-generated")
    assert recover["payload"]["command"] == command
    assert s["origin_reader"].queries == []
    s["api"].procedure_origin_reader = None
    with pytest.raises(ServiceError) as denied:
        s["writer"].execute(command, generated.command_bytes)
    assert denied.value.code == "unsupported_capability"
    s["api"].procedure_origin_reader = s["origin_reader"]

    def lose_reply(path, body, evidence):
        s["writer"].transport(path, body, evidence)
        raise TimeoutError("synthetic generated proposal response loss")

    with pytest.raises(TimeoutError):
        GuardedClient(lose_reply).execute(command, generated.command_bytes)
    receipt = generated.recover(s["reader"], request_id="recover-generated", evidence=canonical(recover))
    assert generated.accept_result(receipt) == receipt
    assert s["writer"].execute(command, generated.command_bytes) == receipt
    assert len(s["origin_reader"].queries) == 1
    assert s["origin_reader"].queries[0]["payload"]["source_ref"] == origin["source_ref"]

    def document(ref, request_id):
        query = {**s["query"], "request_id": request_id, "operation": "case.object.read", "payload": {"ref": ref}}
        return s["reader"].query(query, canonical(query))["data"]["document"]["record"]

    retained = document(receipt["artifact_ref"], "read-retained-proposal")
    original_content = deepcopy(command["payload"]["content"])
    exact_origin = retained["source_refs"].pop()
    assert retained == original_content
    proof = document(exact_origin, "read-exact-procedure-origin")["body"]
    assert proof["classification"] == "generated"
    assert proof["procedure"] == command["payload"]["procedure_origin"]
    assert proof["runtime_support"] == selected["runtime_support"]
    assert proof["runtime_support_sha256"] == sha256(canonical(selected["runtime_support"]))
    assert proof["command_digest"] == generated.command_digest
    assert proof["subject_id"] == "fixture-operator"
