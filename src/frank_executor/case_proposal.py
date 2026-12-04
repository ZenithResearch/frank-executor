"""Compose an inert guarded Service proposal from owner-read Procedure evidence.

This optional composition uses the reviewed Service client. Generated proposals
carry a Procedure publication witness that Service verifies independently. The
legacy proposal operation keeps its original schema and command bytes.
"""
from dataclasses import dataclass
from hashlib import sha256
from uuid import uuid4

from jsonschema import FormatChecker, ValidationError
from process_runtime_client.client import RuntimeClientError
from process_runtime_client.procedure import ProcedureClient
from service_management.errors import ServiceError
from service_management.guarded_client import StrictValidator, validate_result
from service_management.guarded_contracts import OPERATIONS, GuardedCommand, ref_shape
from service_management.guarded_schema import command_v2_schema
from service_management.handling_content import validate_handling_content
from service_management.queries_v2 import QueryV2
from service_management.read_client import ReadClient
from service_management.runtime_port import matches
from service_management.semantic_profile import HANDLING_SCHEMA, SOURCE_SCHEMA, ZN

from .model import Rejected, UnknownOutcome, canonical, decode_json
from .procedure_manifest import ProcedureManifestVerifier


_OPERATION = "case.plan.proposal.publish"
_GENERATED_OPERATION = "case.plan.generated-proposal.publish"
_STORE_KEYS = ("store_id", "dataset_epoch")
_PROCEDURE_ORIGIN_KEYS = (
    "runtime_store", "namespace", "procedure_id", "source_ref", "publication_ref", "pin",
    "manifest", "manifest_input", "manifest_schema_ref",
)
_COMMAND = StrictValidator(command_v2_schema(), format_checker=FormatChecker())


def _require(condition, message):
    if not condition:
        raise Rejected(message)


@dataclass(frozen=True)
class CaseProposalIntent:
    """Exact original publication command and associated Frank origin evidence."""

    command_bytes: bytes
    origin_bytes: bytes
    command_digest: str

    def __post_init__(self):
        _require(type(self.command_bytes) is bytes and type(self.origin_bytes) is bytes,
                 "Publication intent requires the retained command and origin bytes")
        original = GuardedCommand.parse(self.command_bytes)
        origin = self.origin()
        _require(original.operation in {_OPERATION, _GENERATED_OPERATION}
                 and canonical(original.as_dict()) == self.command_bytes
                 and type(origin) is dict and origin.get("schema") == "frank.case-proposal-origin.v1"
                 and canonical(origin) == self.origin_bytes
                 and original.digest == self.command_digest == origin.get("command_digest"),
                 "Retained proposal bytes do not bind the original guarded command")
        if original.operation == _GENERATED_OPERATION:
            _require(original.payload["procedure_origin"] == {key: origin.get(key) for key in _PROCEDURE_ORIGIN_KEYS},
                     "Retained origin differs from the original generated proposal")
            _require(original.payload["runtime_support"] == origin.get("runtime_support"),
                     "Retained support differs from the original generated proposal")

    def command(self):
        return decode_json(self.command_bytes)

    def origin(self):
        return decode_json(self.origin_bytes)

    def recovery_query(self, request_id):
        """Read only. The original publication ID, version and payload stay fixed."""
        original = self.command()
        value = _service_query(request_id, "command.result.get", original["expected_store"],
                               original["resource"]["id"], {"command": original})
        return QueryV2.parse(canonical(value)).as_dict()

    def accept_result(self, result):
        """Associate a positive primary or recovered receipt with this exact intent."""
        command = self.command()
        content = command["payload"]["content"]
        try:
            result = validate_result(command, result)
            same = (result["store"] == self.origin()["service_store"]
                    and result["case_ref"] == content["case_ref"]
                    and result["source_request_ref"] == content["request_ref"]
                    and result["case"]["state"] == "open"
                    and result["case"]["current_plan_revision_id"] is None
                    and result["artifact_ref"]["schema_id"] == self.origin()["proposal_schema_id"]
                    and result["artifact_ref"]["dataset_epoch"] == command["expected_store"]["dataset_epoch"]
                    and all(result[key] is None for key in (
                        "review_ref", "decision_ref", "plan_ref", "supersession_ref", "release",
                        "replacement_intent", "admission_observation")))
        except (ServiceError, ValidationError, ValueError, TypeError, KeyError):
            same = False
        if not same:
            raise UnknownOutcome("Service did not return an exact guarded proposal receipt")
        return decode_json(canonical(result))

    def recover(self, service_reader, *, request_id, evidence):
        """Recover the original subject's committed result using a current read proof."""
        _require(isinstance(service_reader, ReadClient), "A qualified Service reader is required")
        _require(type(evidence) is bytes and evidence, "Current Service recovery evidence is required")
        try:
            reply = service_reader.query(self.recovery_query(request_id), evidence)["data"]
            _require(reply["command_digest"] == self.command_digest,
                     "Service recovery did not bind the original command digest")
            return self.accept_result(reply["result"])
        except (ServiceError, ValidationError, ValueError, OSError, TypeError, KeyError):
            raise UnknownOutcome("Original Service proposal outcome could not be recovered") from None


def _service_query(request_id, operation, expected_store, case_id, payload):
    return {"schema": "service.query.v2", "request_id": request_id, "operation": operation,
            "resource": {"kind": "Case", "id": case_id}, "expected_store": expected_store,
            "payload": payload}


def _procedure_reads(client, runtime_store, namespace, procedure_id, source_ref, pin):
    def read(operation, payload):
        value = {"schema": "procedure.query.v1", "request_id": str(uuid4()), "operation": operation,
                 "expected_store": runtime_store, "namespace": namespace, "payload": payload}
        return client.query(value)["data"]

    selection = {"procedure_id": procedure_id, "source_ref": source_ref}
    source = read("procedure.source.get", selection)["source"]
    publication = read("procedure.publication.get", {**selection, "pin": pin})

    # The history cursor binds the observed head. Reject a later revision, an
    # incomplete page or a selection that changed while reading that history.
    version, cursor = 0, None
    while True:
        page = read("procedure.source.history", {"procedure_id": procedure_id, "limit": 25, "cursor": cursor})
        for row in page["rows"]:
            version += 1
            _require(row["source_version"] == version <= source["source_version"],
                     "Procedure source selection is stale or its history is incomplete")
        cursor = page["next_cursor"]
        if cursor is None:
            _require(page["rows"] and version == source["source_version"]
                     and page["rows"][-1]["source_ref"] == source_ref,
                     "Selected Procedure revision is not the observed source head")
            return source, publication
        _require(page["rows"] and version < source["source_version"],
                 "Procedure source selection has a newer or incomplete history")


def _support_edges(graph, edges, verified_steps):
    _require(type(graph) is dict and type(edges) is list and 1 <= len(edges) <= 512,
             "An explicit handling graph and Runtime support mapping are required")
    node_ids = {node["id"] for node in graph["nodes"]}
    for edge in edges:
        _require(type(edge) is dict and set(edge) == {"node_id", "step_id"}
                 and type(edge["node_id"]) is str and type(edge["step_id"]) is str,
                 "Runtime support edges must identify one handling node and one executable step")
    pairs = {(edge["node_id"], edge["step_id"]) for edge in edges}
    _require(len(pairs) == len(edges) and {node for node, _ in pairs} <= node_ids
             and {step for _, step in pairs} == set(verified_steps),
             "Runtime support mapping differs from the verified executable steps or handling nodes")
    return [{"node_id": node, "step_id": step} for node, step in sorted(pairs)]


def assemble_case_proposal(*, request_id, procedure_client, service_reader, service_read_evidence,
                           runtime_store, namespace, procedure_id, source_ref, publication_ref, pin,
                           manifest_raw, manifest_verifier, service_store, case_ref, request_ref,
                           service_manifest_ref, handling, runtime_inputs, runtime_support, generated=False):
    """Read and validate an exact initial proposal intent. Performs no writes.

    ``handling`` is authored business content with its own recipient and review
    graph. ``runtime_support`` links authored nodes to verified executable steps
    and remains separate. ``runtime_inputs`` supplies the non-manifest inputs.
    ``service_manifest_ref`` is the existing Service version observation for this
    Case, normally produced by the Service owner's manifest preparation command.
    ``generated=True`` selects the explicit owner-verified origin operation for a
    new original intent. A prior command must be recovered under its prior bytes.
    """
    _require(isinstance(procedure_client, ProcedureClient) and isinstance(service_reader, ReadClient)
             and callable(service_read_evidence) and type(manifest_verifier) is ProcedureManifestVerifier,
             "Qualified Procedure, Service and Frank manifest ports are required")
    _require(type(handling) is dict and set(handling) == {
        "instructions", "inputs", "constraints", "source_refs", "review_requirements", "handling_graph",
    }, "Explicit guarded handling content is required")
    _require(type(runtime_inputs) is dict, "Explicit Runtime inputs are required")
    _require(type(generated) is bool, "Select the guarded proposal operation explicitly")
    operation = _GENERATED_OPERATION if generated else _OPERATION
    _require(operation in OPERATIONS, "Installed Service contract lacks the selected proposal operation")

    try:
        selection = decode_json(canonical({
            "runtime_store": runtime_store, "namespace": namespace, "procedure_id": procedure_id,
            "source_ref": source_ref, "publication_ref": publication_ref, "pin": pin,
            "service_store": service_store, "case_ref": ref_shape(case_ref),
            "request_ref": ref_shape(request_ref), "service_manifest_ref": ref_shape(service_manifest_ref),
            "handling": handling, "runtime_inputs": runtime_inputs, "runtime_support": runtime_support,
        }))
        return _assemble(request_id, operation, procedure_client, service_reader, service_read_evidence,
                         manifest_raw, manifest_verifier, **selection)
    except Rejected:
        raise
    except (RuntimeClientError, ServiceError, ValidationError, ValueError, OSError, TypeError, KeyError):
        raise Rejected("Owner evidence or guarded proposal content could not be qualified") from None


def _assemble(request_id, operation, procedure_client, service_reader, service_read_evidence,
              manifest_raw, manifest_verifier, *, runtime_store, namespace, procedure_id,
              source_ref, publication_ref, pin, service_store, case_ref, request_ref,
              service_manifest_ref, handling, runtime_inputs, runtime_support):
    source, publication = _procedure_reads(procedure_client, runtime_store, namespace, procedure_id, source_ref, pin)
    binding = publication["binding"]
    _require(publication["binding_ref"] == publication_ref,
             "Procedure publication differs from the reviewed exact publication reference")
    manifest = binding["manifest"]
    _require(type(manifest_raw) is bytes and sha256(manifest_raw).hexdigest() == manifest["content_hash"]
             and len(manifest_raw) == manifest["byte_length"],
             "Approved Frank manifest differs from the owner publication")

    logical_store = {key: service_store[key] for key in _STORE_KEYS}
    _require(all(item["store_id"] == logical_store["store_id"] for item in (case_ref, request_ref, service_manifest_ref)),
             "Guarded references must resolve within the selected Service store")

    def read(operation, payload):
        query = _service_query(str(uuid4()), operation, logical_store, case_ref["canonical_id"], payload)
        evidence = service_read_evidence(decode_json(canonical(query)))
        _require(type(evidence) is bytes and evidence, "Current Service owner-read evidence is required")
        data = service_reader.query(query, evidence)["data"]
        _require(data["owner_observation"] == service_store, "Service owner activation changed")
        return data

    current = read("case.handling.inspect", {})
    _require(current["case_ref"] == case_ref and current["source_request_ref"] == request_ref,
             "The selected Case or Request revision is stale")
    _require(current["lane"] == "guarded_v2" and current["case"]["state"] == "open"
             and current["case"]["current_plan_revision_id"] is None and not current["legacy_plan"]
             and current["active_replacement_intent_id"] is None,
             "The Case does not have an open initial guarded proposal lane")

    documents = {}

    def resolve(ref, *, expected_type):
        _require(ref["object_type"] == expected_type, "Handling evidence has a different reference type")
        if ref == case_ref:
            return {"record": current["case"]}
        if ref == request_ref:
            return {"record": current["source_request"]}
        key = canonical(ref)
        if key not in documents:
            documents[key] = read("case.object.read", {"ref": ref})["document"]
        return documents[key]

    manifest_doc = resolve(service_manifest_ref, expected_type=ZN + "Artifact")
    record = manifest_doc["record"]
    observed = record["body"]
    _require(manifest_doc["recordSchema"] == SOURCE_SCHEMA and record["kind"] == "manifest"
             and observed["runtime_store"] == runtime_store and observed["pin"] == pin
             and observed["source_revision"] == binding["draft_revision"]
             and sha256(canonical(observed["source_draft"])).hexdigest() == binding["draft_sha256"],
             "Service manifest observation does not match the reviewed Procedure publication")
    compiled = observed["compiled"]
    verified = manifest_verifier(raw=manifest_raw, source=source, source_ref=source_ref, compiled=compiled, pin=pin)
    key = verified["manifest_input"]
    _require(binding["manifest_input"] == key and binding["manifest_schema_ref"] == verified["schema_ref"],
             "Owner publication differs from the current trusted Frank manifest verification")
    _require(key not in runtime_inputs, "The Runtime manifest input is supplied by the exact publication")
    runtime_inputs[key] = manifest
    _require(runtime_inputs.keys() == compiled["inputs"].keys()
             and all(matches(spec, runtime_inputs[name]) for name, spec in compiled["inputs"].items()),
             "Declared Runtime inputs are missing or incompatible with the published compilation")

    content = {**handling, "schema": "case-handling-plan.v1", "case_ref": case_ref, "request_ref": request_ref,
               "obligation": current["case"]["obligation"], "runtime": {
                   "runtime_store": runtime_store, "pin": pin, "inputs": runtime_inputs,
                   "manifest_ref": service_manifest_ref}}
    content = validate_handling_content(content, resolve)
    policy = {row["requirement_id"]: row for row in current["policy"]["release_review_requirements"]}
    _require(all(policy.get(row["requirement_id"], row) == row for row in content["review_requirements"]),
             "Handling review conflicts with the Case owner's current review policy")
    support = _support_edges(content["handling_graph"], runtime_support, verified["step_ids"])
    _require(read("case.handling.inspect", {}) == current, "Guarded Case context changed during assembly")

    procedure_origin = {"runtime_store": runtime_store, "namespace": namespace, "procedure_id": procedure_id,
                        "source_ref": source_ref, "publication_ref": publication_ref, "pin": pin,
                        "manifest": manifest, "manifest_input": key, "manifest_schema_ref": verified["schema_ref"]}
    command = {"schema": "service.command.v2", "request_id": request_id, "operation": operation,
               "expected_store": logical_store, "resource": {"kind": "Case", "id": case_ref["canonical_id"]},
               "expected_version": case_ref["canonical_version"], "payload": {
                   "request_version": request_ref["canonical_version"], "content": content}}
    if operation == _GENERATED_OPERATION:
        command["payload"]["procedure_origin"] = procedure_origin
        command["payload"]["runtime_support"] = support
    _require(_COMMAND.is_valid(command), "Guarded proposal does not match the Service command contract")
    original = GuardedCommand.parse(canonical(command))
    origin = {"schema": "frank.case-proposal-origin.v1", "command_digest": original.digest,
              "proposal_schema_id": HANDLING_SCHEMA, "service_store": service_store,
              "service_manifest_ref": service_manifest_ref, "policy_ref": current["policy_ref"],
              "runtime_support": support, **procedure_origin}
    return CaseProposalIntent(canonical(original.as_dict()), canonical(origin), original.digest)
