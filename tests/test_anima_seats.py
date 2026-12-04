"""Anima roles with disposable Case, source and Matrix ports."""
from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path

import pytest
from service_management.case_matrix_evidence import DELIVERY_SCHEMA, RESPONSE_SCHEMA
from service_management.semantic_profile import REVIEW_SCHEMA, SOURCE_SCHEMA

from frank_executor.anima_seat_sources import AnimaSeatSources, NARRATIVE, QA, SOURCE_REVISION, seat_source_binding
from frank_executor.anima_seats import AnimaSeatAdapter, response_schema, response_schema_pin
from frank_executor.journal import Journal
from frank_executor.model import Rejected, canonical, decode_json, digest
from test_case_matrix_dispatch import MESSAGE, fixture as matrix_fixture, ref, scope


BRAND = "Q1 disposable fixture organization"
SELECTOR_FIELDS = ("service_store", "case_ref", "release_id", "node_id", "admission_id")
PACKAGE_PATH = "notes/q1-disposable-package.md"


@pytest.fixture
def retained_sources():
    root = Path(os.environ.get("FRANK_Q1_ROLE_FIXTURE") or
                Path(__file__).resolve().parents[2] / "source-fixture" / "seats")
    if not root.is_dir():
        pytest.skip("Exact retained Anima role sources were not selected")
    return root


def test_exact_review_exports_match_producer_pins():
    contracts = Path(__file__).resolve().parents[1] / "contracts"
    for role, filename in (
        (NARRATIVE, "anima-narrative-response.v1.schema.json"),
        (QA, "anima-qa-response.v1.schema.json"),
    ):
        raw = (contracts / filename).read_bytes()
        assert raw == canonical(response_schema(role))
        assert sha256(raw).hexdigest() == response_schema_pin(role)["sha256"]
    pins = (contracts / "fixtures" / "anima-seat-source-pins.v1.json").read_bytes()
    assert pins == canonical({role: {"source_binding": seat_source_binding(role),
                                     "response_schema": response_schema_pin(role)} for role in (NARRATIVE, QA)})


def fixture_intake():
    # Role adapter protocol fixture. It is separate from the selected Anima
    # intake and its open business readiness gates.
    brief = {"organization_name": BRAND, "brand_brief": "Transport-only test."}
    return {"schema": "service.intake.v1", "request_id": "q1-protocol-fixture", "idempotency_key": "q1-protocol-submit",
            "service": {"provider_id": "zenith", "service_id": "zenith.anima.brand-package", "service_version": "fixture-1"},
            "brief": {"schema": "service.reviewed-brief.v1", "revision": 1, "content_hash": digest(brief), "values": brief},
            "references": [{"schema": "service.artifact-manifest.v1", "artifact_id": "fixture-reference",
                            "content_hash": "3" * 64, "byte_length": 4, "media_type": "image/png", "filename": "fixture.png"}],
            "submitted_at": "2026-10-21T18:00:00Z"}


class RoleFixture:
    def __init__(self, role, entity, matrix_fixture, root):
        self.role = role
        self.matrix, make_dispatcher, current, _, self.journal = matrix_fixture
        self.scope = scope(entity)
        self.scope["node_id"] = f"q1-{role}"
        self.scope["route"]["response_schema"] = response_schema_pin(role)
        self.objects = {}
        self.inputs = self.make_inputs(role)
        directory = self.scope["route"]["directory_ref"]
        self.node = {"id": self.scope["node_id"], "kind": "task", "content_refs": list(self.inputs.values()),
                     "responsibility": {"role_id": role, "source_ref": directory, "entity": None,
                                        "route": {"route_id": self.scope["route"]["route_id"],
                                                  "source_ref": directory, "transport": "matrix"}}}
        self.scope["node_sha256"] = digest(self.node)
        current[0] = self.scope
        intake = fixture_intake()
        readiness = {"intake_sha256": digest(intake), "brief_content_hash": intake["brief"]["content_hash"],
                     "reference_disposition": "retained-references",
                     "brief_review_ref": self.artifact("fixture-review-ref", None, schema=REVIEW_SCHEMA),
                     "reference_disposition_ref": self.artifact("fixture-reference-disposition", None)}
        self.admission = {"scope": self.scope, "node": self.node, "source_binding": seat_source_binding(role),
                          "intake_utf8": canonical(intake).decode(), "readiness": readiness,
                          "inputs": self.inputs, "reviewed_message": MESSAGE}
        sources = AnimaSeatSources(revision=SOURCE_REVISION, read_file=lambda path: (root / path).read_bytes())
        self.adapter = AnimaSeatAdapter(sources, make_dispatcher(), read_admission=self.read_admission,
                                        read_case_object=self.read_object)
        self.selector = {field: self.scope[field] for field in SELECTOR_FIELDS}

    def artifact(self, name, body, *, schema=SOURCE_SCHEMA, kind="original"):
        artifact = ref(name, schema=schema)
        document = {"id": artifact["object_id"], "recordSchema": schema,
                    "record": {"source_id": name, "kind": kind, "body": body, "source_refs": []}}
        artifact.update(sha256=digest(document), byte_length=len(canonical(document)))
        self.objects[artifact["object_id"]] = {"case_id": self.scope["case_ref"]["canonical_id"],
                                               "owner_observation": self.scope["service_store"],
                                               "object_ref": artifact, "document": document}
        return artifact

    def make_inputs(self, role):
        if role == NARRATIVE:
            return {"strategy_handoff": self.artifact("fixture-seat-3", {
                "seat": 3, "agent": "brand-strategy", "client": BRAND, "sensory_brand_map": {"fixture": True},
                "somatic_markers": ["fixture"], "brand_rituals": ["fixture"], "smash_elements": {"fixture": True},
            })}
        return {
            "creative_director_handoff": self.artifact("fixture-seat-7", {
                "seat": 7, "agent": "creative-director", "client": BRAND,
                "brand_package_location": PACKAGE_PATH,
                "seat_8_brief": {"confirmed_complete": [], "known_gaps": [], "open_client_questions": [],
                                 "stress_test_targets": [], "package_location": PACKAGE_PATH},
            }),
            "brand_package": self.artifact("fixture-package", {"source_path": PACKAGE_PATH, "markdown": "Fixture."}),
            "knowledge_snapshot": self.artifact("fixture-vault", {"client": BRAND, "snapshot_id": "fixture-snapshot",
                                                                   "queries": [BRAND], "findings": []}, kind="knowledge-base"),
        }

    def read_admission(self, role, selector):
        return deepcopy(self.admission) if role == self.role and selector == self.selector else None

    def read_object(self, case_ref, reference):
        if case_ref != self.scope["case_ref"]:
            raise PermissionError("wrong test Case")
        return deepcopy(self.objects[reference["object_id"]])

    def prepare(self):
        if self.role == NARRATIVE:
            return self.adapter.prepare_narrative(self.selector)
        return self.adapter.prepare_qa(self.selector)

    def fixture_response(self, selected, *, mismatched=False, empty_section=False):
        outputs = ({"narrative_handoff": self.artifact("fixture-seat-4", {
                        "seat": 4, "agent": NARRATIVE, "client": BRAND,
                        "narrative_artifacts": {} if empty_section else {"fixture": True},
                        "platform_style_guide": {"fixture": True},
                    }), "writing_summary": self.artifact("fixture-summary", "fixture " * 500)}
                   if self.role == NARRATIVE else {
                       "updated_package": self.artifact("fixture-edited", {"source_path": PACKAGE_PATH, "markdown": "Fixture issue."}),
                       "qa_report": self.artifact("fixture-qa", {"seat": 8, "agent": QA, "client": BRAND,
                           "change_log": [], "package_status": "has-blocking-gaps",
                           "skill_1_brand_alignment": {} if empty_section else {"fixture": True},
                           "skill_2_cross_artifact_consistency": {"fixture": True},
                           "skill_3_accessibility_scan": {"fixture": True}}),
                   })
        intent = Journal(self.journal).case_matrix_delivery(selected.intent.delivery_id, selected.intent.intent_sha256)["intent"]
        keyed = {key: self.scope[key] for key in ("case_ref", "plan_ref", "release_id")}
        ack = {"delivery_id": selected.intent.delivery_id, "intent_sha256": selected.intent.intent_sha256,
               "correlation_id": "wrong" if mismatched else selected.intent.correlation_id}
        delivery = self.artifact("fixture-delivery", {"schema": DELIVERY_SCHEMA, **keyed,
            "observation": {"intent": intent, "ack": ack}}, kind="outcome")
        response = self.artifact("fixture-response", {"schema": RESPONSE_SCHEMA, **keyed,
            "delivery_ref": delivery, "result": outputs}, kind="outcome")
        return response, outputs


@pytest.mark.parametrize("role,entity", [(NARRATIVE, "zn:Person"), (QA, "zn:Agent"),
                                         (NARRATIVE, "zn:Agent"), (QA, "zn:Person")])
def test_role_retains_distinct_reviewed_scope_for_either_entity(role, entity, matrix_fixture, retained_sources):
    fixture = RoleFixture(role, entity, matrix_fixture, retained_sources)
    selected = fixture.prepare()
    retained = Journal(fixture.journal).case_matrix_delivery(selected.intent.delivery_id, selected.intent.intent_sha256)
    assert retained["intent"]["owner_scope"]["recipient"]["type"] == entity
    assert retained["intent"]["owner_scope"]["route"]["response_schema"] == response_schema_pin(role)
    assert retained["state"] == "intent"
    response, outputs = fixture.fixture_response(selected)
    assert fixture.adapter.verify_response(selected, response) == outputs
    wrong, _ = fixture.fixture_response(selected, mismatched=True)
    with pytest.raises(Rejected, match="another retained Case delivery"):
        fixture.adapter.verify_response(selected, wrong)
    assert fixture.matrix.requests == fixture.matrix.puts == []


def test_original_intake_with_absent_reference_disposition_stays_unadmitted(matrix_fixture, retained_sources):
    fixture = RoleFixture(NARRATIVE, "zn:Person", matrix_fixture, retained_sources)
    original = retained_sources.parent / "intake-request.fixture.json"
    raw = original.read_bytes()
    fixture.admission["intake_utf8"] = raw.decode()
    protocol_readiness = fixture.admission.pop("readiness")
    fixture.admission["readiness"] = None
    with pytest.raises(Rejected, match="separate brief readiness and visual-reference disposition"):
        fixture.prepare()
    # Even metadata matching the exact bytes cannot treat an empty manifest
    # as evidence that references were provided.
    fixture.admission["readiness"] = {
        **protocol_readiness, "intake_sha256": sha256(raw).hexdigest(),
        "brief_content_hash": decode_json(raw)["brief"]["content_hash"],
    }
    with pytest.raises(Rejected, match="exact separately reviewed reference disposition"):
        fixture.prepare()
    assert fixture.matrix.requests == fixture.matrix.puts == []


@pytest.mark.parametrize("role", [NARRATIVE, QA])
def test_empty_role_work_product_is_not_verified(matrix_fixture, retained_sources, role):
    fixture = RoleFixture(role, "zn:Agent", matrix_fixture, retained_sources)
    selected = fixture.prepare()
    response, _ = fixture.fixture_response(selected, empty_section=True)
    with pytest.raises(Rejected, match="required structured work product"):
        fixture.adapter.verify_response(selected, response)


@pytest.mark.parametrize("change,reason", [
    ("source", "source, node, admission or response schema"),
    ("role", "exact selected Entity"),
    ("entity", "exact selected Entity"),
    ("schema", "source, node, admission or response schema"),
    ("input", "seat-specific upstream input selection"),
    ("foreign-artifact", "immutable Case evidence"),
    ("package-revision", "exact Seat 7 brief"),
    ("vault", "authorized vault observations"),
])
def test_qa_denies_substituted_owner_selection(change, reason, matrix_fixture, retained_sources):
    fixture = RoleFixture(QA, "zn:Agent", matrix_fixture, retained_sources)
    if change == "source":
        fixture.admission["source_binding"]["revision"] = "different-sop"
    elif change == "role":
        fixture.node["responsibility"]["role_id"] = NARRATIVE
        fixture.scope["node_sha256"] = digest(fixture.node)
    elif change == "entity":
        fixture.node["responsibility"]["entity"] = {**fixture.scope["recipient"], "type": "zn:Person"}
        fixture.scope["node_sha256"] = digest(fixture.node)
    elif change == "schema":
        fixture.scope["route"]["response_schema"] = response_schema_pin(NARRATIVE)
    elif change == "input":
        fixture.inputs.pop("knowledge_snapshot")
    elif change == "foreign-artifact":
        fixture.objects[fixture.inputs["brand_package"]["object_id"]]["case_id"] = "different-case"
    else:
        field = "brand_package" if change == "package-revision" else "knowledge_snapshot"
        other = (fixture.artifact("wrong-package", {"source_path": "notes/other.md", "markdown": "Wrong."})
                 if change == "package-revision" else fixture.artifact("missing-vault", {}, kind="knowledge-base"))
        fixture.node["content_refs"] = [other if value == fixture.inputs[field] else value for value in fixture.node["content_refs"]]
        fixture.inputs[field] = other
        fixture.scope["node_sha256"] = digest(fixture.node)
    with pytest.raises(Rejected, match=reason):
        fixture.prepare()
    assert fixture.matrix.requests == fixture.matrix.puts == []


def test_changed_retained_role_skill_denies(retained_sources):
    def read(path):
        content = (retained_sources / path).read_bytes()
        return content + b"\n" if path.endswith("accessibility-scan/SKILL.md") else content

    reader = AnimaSeatSources(revision=SOURCE_REVISION, read_file=read)
    with pytest.raises(Rejected, match="source differs from its pin"):
        reader.verify(QA)
