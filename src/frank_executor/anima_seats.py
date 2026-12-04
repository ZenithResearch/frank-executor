"""Prepare the retained Anima Narrative and QA assignments through Case owner ports."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath

from jsonschema import Draft202012Validator, FormatChecker
from service_management.case_matrix_evidence import DELIVERY_SCHEMA, RESPONSE_SCHEMA
from service_management.client_intake import Intake
from service_management.errors import ServiceError
from service_management.guarded_contracts import ref_shape
from service_management.guarded_schema import object_ref_schema
from service_management.semantic_profile import REVIEW_SCHEMA, SOURCE_SCHEMA, ZN

from .anima_seat_sources import AnimaSeatSources, NARRATIVE, QA, seat_source
from .case_matrix_dispatch import CaseMatrixDispatcher, CaseMatrixIntent
from .model import Rejected, canonical, decode_json, digest, identity


_SELECTORS = ("service_store", "case_ref", "release_id", "node_id", "admission_id")
_QA_STATUSES = {"production-ready", "conditionally-ready", "has-blocking-gaps"}


def _closed(value, fields, label):
    if type(value) is not dict or set(value) != set(fields):
        raise Rejected(f"Exact Anima {label} is required")


def response_schema(role):
    """Portable role result shape for the Service owner's reviewed schema registry."""
    outputs = seat_source(role).outputs
    ref = object_ref_schema()
    ref["properties"]["object_type"] = {"const": ZN + "Artifact"}
    ref["properties"]["schema_id"] = {"const": SOURCE_SCHEMA}
    return {"$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": f"urn:zenith:frank:anima:{role}:response:v1", "type": "object",
            "required": list(outputs), "additionalProperties": False,
            "properties": {name: ref for name in outputs}}


def response_schema_pin(role):
    schema = response_schema(role)
    return {"id": schema["$id"], "sha256": digest(schema)}


@dataclass(frozen=True)
class PreparedAnimaSeat:
    """One reviewed role route and its retained Case Matrix intent."""

    role: str
    intent: CaseMatrixIntent
    _scope: bytes
    _brand: str
    _input_path: str | None


class AnimaSeatAdapter:
    """Separate Narrative and QA paths using the shared reviewed Case transport.

    ``read_admission(role, selector)`` is a trusted owner composition port. It
    supplies the current admitted node, selected producer inputs, and separate
    verified Anima brief and reference decisions. A Case artifact read alone
    cannot supply that authority. ``read_case_object(case_ref, reference)``
    returns validated ``case.object.read`` data through the scoped owner port.
    """

    def __init__(self, sources, dispatcher=None, *, read_admission, read_case_object):
        if (not isinstance(sources, AnimaSeatSources)
                or (dispatcher is not None and not isinstance(dispatcher, CaseMatrixDispatcher))
                or not callable(read_admission) or not callable(read_case_object)):
            raise Rejected("Anima seat execution requires the selected Case owner ports")
        self._sources, self._dispatcher = sources, dispatcher
        self._read_admission, self._read_case_object = read_admission, read_case_object

    def _record(self, scope, reference, schema=SOURCE_SCHEMA):
        try:
            reference = ref_shape(decode_json(canonical(reference)))
            store = scope["service_store"]
            if (reference["object_type"] != ZN + "Artifact" or reference["schema_id"] != schema
                    or any(reference[key] != store[key] for key in ("store_id", "dataset_epoch"))):
                raise Rejected("Anima artifact is outside the selected owner or evidence profile")
            result = self._read_case_object(scope["case_ref"], reference)
            _closed(result, ("case_id", "owner_observation", "object_ref", "document"), "Case artifact readback")
            document = result["document"]
            raw = canonical(document)
            if (result["case_id"] != scope["case_ref"]["canonical_id"] or result["owner_observation"] != store
                    or result["object_ref"] != reference or document["id"] != reference["object_id"]
                    or document["recordSchema"] != schema or sha256(raw).hexdigest() != reference["sha256"]
                    or len(raw) != reference["byte_length"]):
                raise Rejected("Anima artifact readback differs from the selected immutable Case evidence")
            return document["record"]
        except Rejected:
            raise
        except (KeyError, TypeError, ValueError, ServiceError, OSError) as error:
            raise Rejected("Selected Anima Case artifact is unavailable or malformed") from error

    def _body(self, scope, reference, kind):
        record = self._record(scope, reference)
        if record["kind"] != kind:
            raise Rejected("Anima artifact has a different retained role")
        return record["body"]

    def _ready_intake(self, admission, scope):
        review = admission["readiness"]
        if review is None:
            raise Rejected("Anima needs separate brief readiness and visual-reference disposition evidence")
        _closed(review, ("intake_sha256", "brief_content_hash", "brief_review_ref",
                         "reference_disposition_ref", "reference_disposition"), "readiness observation")
        raw = admission["intake_utf8"].encode("utf-8")
        intake = Intake.parse(raw)
        references = decode_json(intake.references_json)
        brand = intake.values.get("organization_name")
        if (type(brand) is not str or not brand.strip() or len(brand) > 200
                or intake.provider_id != "zenith" or intake.service_id != "zenith.anima.brand-package"
                or (review["intake_sha256"], review["brief_content_hash"])
                != (sha256(raw).hexdigest(), intake.brief_hash)):
            raise Rejected("Anima readiness belongs to different intake or brief evidence")
        disposition = "retained-references" if references else "explicit-no-references"
        if review["reference_disposition"] != disposition or review["brief_review_ref"] == review["reference_disposition_ref"]:
            raise Rejected("Anima needs the exact separately reviewed reference disposition")
        # Owner review semantics come from the admitted readiness port. These
        # readbacks independently fence both evidence references to the Case.
        self._record(scope, review["brief_review_ref"], REVIEW_SCHEMA)
        self._record(scope, review["reference_disposition_ref"])
        return brand

    @staticmethod
    def _handoff(body, *, number, agent, brand, fields):
        if (type(body) is not dict or type(body.get("seat")) is not int or body["seat"] != number
                or body.get("agent") != agent or body.get("client") != brand or not set(fields) <= set(body)):
            raise Rejected("Anima handoff belongs to another client, seat, or work product")

    @staticmethod
    def _sections(body, fields):
        if any(type(body.get(name)) is not kind or not body[name] for name, kind in fields.items()):
            raise Rejected("Anima handoff is missing a required structured work product")

    @staticmethod
    def _package(body):
        _closed(body, ("source_path", "markdown"), "brand package artifact")
        path, text = body["source_path"], body["markdown"]
        if (type(path) is not str or not path or "\\" in path or "\0" in path
                or PurePosixPath(path).is_absolute() or any(part in {"", ".", ".."} for part in path.split("/"))
                or type(text) is not str or not text.strip() or "\0" in text):
            raise Rejected("Anima package requires a retained logical path and Markdown bytes")
        return path

    def _narrative(self, scope, inputs, brand):
        strategy = self._body(scope, inputs["strategy_handoff"], "original")
        sections = {"sensory_brand_map": dict, "somatic_markers": list,
                    "brand_rituals": list, "smash_elements": dict}
        self._handoff(strategy, number=3, agent="brand-strategy", brand=brand,
                      fields=sections)
        self._sections(strategy, sections)
        return None

    def _qa(self, scope, inputs, brand):
        director = self._body(scope, inputs["creative_director_handoff"], "original")
        self._handoff(director, number=7, agent="creative-director", brand=brand,
                      fields=("brand_package_location", "seat_8_brief"))
        path = self._package(self._body(scope, inputs["brand_package"], "original"))
        brief = director["seat_8_brief"]
        if (type(brief) is not dict or any(type(brief.get(name)) is not list for name in (
                "confirmed_complete", "known_gaps", "open_client_questions", "stress_test_targets"))
                or director["brand_package_location"] != path or brief.get("package_location", path) != path):
            raise Rejected("Anima QA needs the exact Seat 7 brief and its selected package revision")
        snapshot = self._body(scope, inputs["knowledge_snapshot"], "knowledge-base")
        _closed(snapshot, ("client", "snapshot_id", "queries", "findings"), "authorized vault observations")
        queries = snapshot["queries"]
        if (snapshot["client"] != brand or type(queries) is not list or not queries
                or not all(type(query) is str and query.strip() for query in queries)
                or type(snapshot["findings"]) is not list):
            raise Rejected("Anima QA needs the recorded vault search for the selected client")
        identity(snapshot["snapshot_id"])
        return path

    def _qualify(self, role, selector):
        seat_source(role)
        try:
            selection = decode_json(canonical(selector))
            _closed(selection, _SELECTORS, "Case dispatch selector")
            admitted = self._read_admission(role, selection)
            _closed(admitted, ("scope", "node", "source_binding", "intake_utf8", "readiness", "inputs",
                               "reviewed_message"), "owner admission")
            scope, node, inputs = admitted["scope"], admitted["node"], admitted["inputs"]
            if (any(scope[key] != selection[key] for key in _SELECTORS)
                    or admitted["source_binding"] != self._sources.verify(role)
                    or scope["route"]["response_schema"] != response_schema_pin(role)
                    or node["id"] != scope["node_id"] or digest(node) != scope["node_sha256"]
                    or node["kind"] not in ({"task"} if role == NARRATIVE else {"task", "review"})):
                raise Rejected("Anima role source, node, admission or response schema differs")
            assignment = node["responsibility"]
            route = assignment["route"]
            if (assignment["role_id"] != role or assignment["entity"] not in (None, scope["recipient"])
                    or assignment["source_ref"] != scope["route"]["directory_ref"]
                    or route != {"route_id": scope["route"]["route_id"], "transport": "matrix",
                                 "source_ref": scope["route"]["directory_ref"]}):
                raise Rejected("Anima role lacks the exact selected Entity and Matrix route")
            _closed(inputs, seat_source(role).inputs, "seat-specific upstream input selection")
            if any(reference not in node["content_refs"] for reference in inputs.values()):
                raise Rejected("Anima upstream evidence is outside the reviewed handling node")
            brand = self._ready_intake(admitted, scope)
            input_path = (self._narrative if role == NARRATIVE else self._qa)(scope, inputs, brand)
            return scope, admitted["reviewed_message"], brand, input_path
        except Rejected:
            raise
        except (KeyError, TypeError, ValueError, ServiceError, OSError) as error:
            raise Rejected("Anima role admission is unavailable or malformed") from error

    def _prepare(self, role, selector):
        if self._dispatcher is None:
            raise Rejected("Anima direct preparation requires a configured Case Matrix dispatcher")
        scope, message, brand, input_path = self._qualify(role, selector)
        intent = self._dispatcher.prepare(scope, message)
        return PreparedAnimaSeat(role, intent, canonical(scope), brand, input_path)

    def prepare_narrative(self, selector):
        return self._prepare(NARRATIVE, selector)

    def prepare_qa(self, selector):
        return self._prepare(QA, selector)

    def verify_response(self, selected, response_reference):
        """Validate retained role outputs after the Service owner's Matrix admission."""
        if type(selected) is not PreparedAnimaSeat:
            raise Rejected("Anima response requires the exact prepared seat intent")
        try:
            scope = decode_json(selected._scope)
            response = self._body(scope, response_reference, "outcome")
            delivery = self._body(scope, response["delivery_ref"], "outcome")
            transport = delivery["observation"]
            ack = transport["ack"]
            if (scope["route"]["response_schema"] != response_schema_pin(selected.role)
                    or response["schema"] != RESPONSE_SCHEMA or delivery["schema"] != DELIVERY_SCHEMA
                    or any(response[key] != scope[key] or delivery[key] != scope[key]
                           for key in ("case_ref", "plan_ref", "release_id"))
                    or transport["intent"]["owner_scope"] != scope
                    or (ack["delivery_id"], ack["intent_sha256"], ack["correlation_id"])
                    != (selected.intent.delivery_id, selected.intent.intent_sha256, selected.intent.correlation_id)):
                raise Rejected("Anima response belongs to another retained Case delivery")
            result = response["result"]
            if not Draft202012Validator(response_schema(selected.role), format_checker=FormatChecker()).is_valid(result):
                raise Rejected("Anima response does not match the selected seat output schema")
            number = seat_source(selected.role).number
            if selected.role == NARRATIVE:
                handoff = self._body(scope, result["narrative_handoff"], "original")
                sections = {"narrative_artifacts": dict, "platform_style_guide": dict}
                self._handoff(handoff, number=number, agent=NARRATIVE, brand=selected._brand, fields=sections)
                self._sections(handoff, sections)
                summary = self._body(scope, result["writing_summary"], "original")
                if type(summary) is not str or not 500 <= len(summary.split()) <= 1000:
                    raise Rejected("Anima Narrative requires the retained 500 to 1000 word summary")
            else:
                package = self._body(scope, result["updated_package"], "original")
                report = self._body(scope, result["qa_report"], "original")
                sections = {"skill_1_brand_alignment": dict, "skill_2_cross_artifact_consistency": dict,
                            "skill_3_accessibility_scan": dict}
                self._handoff(report, number=number, agent=QA, brand=selected._brand,
                              fields=("change_log", "package_status", *sections))
                self._sections(report, sections)
                if (self._package(package) != selected._input_path or type(report["change_log"]) is not list
                        or report["package_status"] not in _QA_STATUSES):
                    raise Rejected("Anima QA needs the exact edited package and classified report")
            return result
        except Rejected:
            raise
        except (KeyError, TypeError, ValueError) as error:
            raise Rejected("Anima owner response evidence is malformed") from error
