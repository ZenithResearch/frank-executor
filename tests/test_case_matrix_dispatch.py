from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json

import httpx
import pytest
from service_management.semantic_profile import CASE_SCHEMA, DIRECTORY_SCHEMA, HANDLING_SCHEMA, PLAN_SCHEMA, SOURCE_SCHEMA, ZN

from frank_executor.case_matrix_dispatch import CASE_DISPATCH_MSGTYPE, CaseMatrixDispatcher
from frank_executor.integrations.matrix import MatrixAdapter
from frank_executor.journal import Journal
from frank_executor.model import Rejected, UnknownOutcome, digest

from conftest import arun


STORE = {"store_id": "11111111-1111-4111-8111-111111111111", "dataset_epoch": "22222222-2222-4222-8222-222222222222"}
ACTIVATED_STORE = {**STORE, "activation_id": "33333333-3333-4333-8333-333333333333"}
ACCOUNT = {"integration_id": "matrix-fixture", "homeserver": "https://matrix.example.test",
           "homeserver_id": "urn:fixture:matrix-homeserver", "account_id": "@frank:matrix.example.test", "device_id": "FIXTURE"}
ROOM = "!case:matrix.example.test"
SENDER = "@recipient:matrix.example.test"
MESSAGE = "Review the retained fixture evidence."


def ref(identifier, kind="Artifact", schema="urn:test:artifact"):
    return {"schema": "service.object-ref.v1", **STORE, "object_id": f"urn:fixture:{identifier}", "object_revision": 1,
            "sha256": digest(identifier), "byte_length": 10, "object_type": ZN + kind, "canonical_id": identifier,
            "canonical_version": 1, "schema_id": schema, "schema_sha256": "a" * 64, "context_id": "urn:fixture:context",
            "context_sha256": "b" * 64, "definition_set_digest": "c" * 64,
            "profile_id": "urn:fixture:profile", "profile_sha256": "d" * 64}


def scope(kind="zn:Person"):
    return {"service_store": ACTIVATED_STORE, "case_ref": ref("case-one", "Case", CASE_SCHEMA),
            "proposal_ref": ref("proposal-one", schema=HANDLING_SCHEMA), "plan_ref": ref("plan-one", "CasePlan", PLAN_SCHEMA),
            "release_id": "release-one", "release_sha256": "1" * 64, "node_id": "quality-review", "node_sha256": "2" * 64,
            "admission_id": "original-dispatch", "message_sha256": sha256(MESSAGE.encode()).hexdigest(),
            "recipient": {"iri": "urn:fixture:recipient", "type": kind},
            "route": {"route_id": "case-review", "directory_ref": ref("directory", schema=DIRECTORY_SCHEMA),
                      "sender_binding_ref": ref("sender-binding", schema=SOURCE_SCHEMA), "matrix_user_id": SENDER, "room_id": ROOM,
                      "homeserver_id": ACCOUNT["homeserver_id"], "response_schema": {"id": "urn:fixture:response", "sha256": "3" * 64},
                      "starts_at_ms": 1000, "ends_at_ms": 2000}}


class MockMatrix:
    lost = False
    encrypted = False
    joined = True
    can_send = True
    device_id = ACCOUNT["device_id"]
    late_change = None
    on_put = None
    invalid_encryption_response = None

    def __init__(self):
        self.puts = []
        self.requests = []
        self.effects = {}

    def __call__(self, request):
        assert request.headers["authorization"] == "Bearer mock-only"
        path = request.url.path
        self.requests.append(path)
        if path.endswith("/account/whoami"):
            return httpx.Response(200, json={"user_id": ACCOUNT["account_id"], "device_id": self.device_id})
        if path.endswith("/state/m.room.member/" + ACCOUNT["account_id"]):
            assert f"/rooms/{ROOM}/" in path
            return httpx.Response(200, json={"membership": "join" if self.joined else "leave"})
        if path.endswith("/state/m.room.encryption"):
            if self.invalid_encryption_response is not None:
                return self.invalid_encryption_response
            return (httpx.Response(200, json={"algorithm": "m.megolm.v1.aes-sha2"}) if self.encrypted
                    else httpx.Response(404, json={"errcode": "M_NOT_FOUND"}))
        if path.endswith("/state/m.room.power_levels"):
            if self.late_change:
                self.late_change()
            return httpx.Response(200, json={"events_default": 50, "users": {ACCOUNT["account_id"]: 50 if self.can_send else 0}})
        event_type = "m.room.encrypted" if self.encrypted else "m.room.message"
        assert request.method == "PUT" and f"/send/{event_type}/" in path
        assert request.headers["content-type"] == "application/json"
        if self.on_put:
            self.on_put()
        self.puts.append((request.url.raw_path, request.content))
        event = self.effects.setdefault(request.url.raw_path, "$fixture-event-" + str(len(self.effects)))
        if self.lost:
            self.lost = False
            raise httpx.ReadTimeout("mock committed before response loss", request=request)
        return httpx.Response(200, json={"event_id": event})


@pytest.fixture
def fixture(tmp_path):
    mock = MockMatrix()
    adapter = MatrixAdapter(ACCOUNT["integration_id"], {"homeserver": ACCOUNT["homeserver"],
        "account_id": ACCOUNT["account_id"], "token_ref": "secret:mock-only",
        "routes": {"case-review": {"room_id": ROOM, "sender_id": SENDER}}},
        client=httpx.AsyncClient(transport=httpx.MockTransport(mock)), secret_resolver=lambda _: "mock-only")
    current, now = [scope()], [1500]

    def owner(selector):
        value = current[0]
        keys = ("service_store", "case_ref", "release_id", "node_id", "admission_id")
        return deepcopy(value) if value is not None and selector == {key: value[key] for key in keys} else None

    path = tmp_path / "frank.db"

    def dispatcher(account=ACCOUNT, case_encryption=None):
        return CaseMatrixDispatcher(Journal(path), adapter, account=account, current_owner_scope=owner, clock=lambda: now[0],
                                    case_encryption=case_encryption)

    arun(adapter.connect())
    mock.requests.clear()
    try:
        yield mock, dispatcher, current, now, path
    finally:
        arun(adapter.close())
        arun(adapter.client.aclose())


@pytest.mark.parametrize("entity_type", ["zn:Person", "zn:Agent", "zn:Entity"])
def test_reviewed_entity_dispatch_retains_ack_only(fixture, entity_type):
    mock, dispatcher, current, _, path = fixture
    current[0] = scope(entity_type)
    application = dispatcher()
    intent = application.prepare(current[0], MESSAGE)
    assert application.prepare(current[0], MESSAGE) == intent
    assert mock.requests == []
    ack = arun(application.dispatch(intent))
    assert ack == {"schema": "frank.case-matrix-ack.v1", "delivery_id": intent.delivery_id,
                   "correlation_id": intent.correlation_id, "intent_sha256": intent.intent_sha256,
                   "homeserver_id": ACCOUNT["homeserver_id"], "room_id": ROOM, "event_id": "$fixture-event-0"}
    assert len(mock.puts) == 1 and mock.puts[0][0].endswith(intent.delivery_id.encode())
    message = json.loads(mock.puts[0][1])
    assert message == {"msgtype": CASE_DISPATCH_MSGTYPE, "body": MESSAGE, CASE_DISPATCH_MSGTYPE: {
        "delivery_id": intent.delivery_id, "correlation_id": intent.correlation_id, "case_id": "case-one",
        "release_id": "release-one", "plan_sha256": current[0]["plan_ref"]["sha256"], "node_id": "quality-review",
        "route_id": "case-review", "response_schema": current[0]["route"]["response_schema"],
    }}
    journal = Journal(path)
    assert journal.unresolved() == []
    assert journal.case_matrix_delivery(intent.delivery_id, intent.intent_sha256)["ack"] == ack
    assert arun(dispatcher().recover(intent)) == ack and len(mock.puts) == 1


def test_lost_reply_requires_explicit_byte_identical_recovery_after_restart(fixture):
    mock, dispatcher, current, _, path = fixture
    original = dispatcher()
    intent = original.prepare(current[0], MESSAGE)

    def observed_before_put():
        assert Journal(path).case_matrix_delivery(intent.delivery_id, intent.intent_sha256)["state"] == "unknown"

    mock.on_put = observed_before_put
    mock.lost = True
    with pytest.raises(UnknownOutcome):
        arun(original.dispatch(intent))
    assert Journal(path).case_matrix_delivery(intent.delivery_id, intent.intent_sha256)["state"] == "unknown"
    revived = dispatcher()
    with pytest.raises(UnknownOutcome):
        arun(revived.dispatch(intent))
    with pytest.raises(Rejected):
        arun(revived.recover(replace(intent, correlation_id="forged")))
    with pytest.raises(Rejected):
        arun(revived.recover(replace(intent, intent_sha256="0" * 64)))
    with pytest.raises(Rejected):
        arun(dispatcher({**ACCOUNT, "device_id": "OTHER"}).recover(intent))
    assert len(mock.puts) == 1
    receipt = arun(revived.recover(intent))
    assert receipt["event_id"] == "$fixture-event-0"
    assert mock.puts[0] == mock.puts[1] and len(mock.effects) == 1


@pytest.mark.parametrize("change", ["room-mode", "account-device", "owner-scope"])
def test_encrypted_dispatch_rechecks_matrix_and_owner_after_crypto(fixture,change):
    mock, dispatcher, current, _, path = fixture
    mock.encrypted = True
    matrix = dispatcher()._matrix
    matrix.encrypted_case_rooms = frozenset({ROOM})

    class ChangesWhileEncrypting:
        async def encrypt(self, selection):
            if change == "room-mode":
                mock.encrypted = False
            elif change == "account-device":
                mock.device_id = "MOVED"
            else:
                current[0] = None
            return {"account":selection["account"],"room_id":ROOM,"transaction_id":selection["transaction_id"],
                    "intent_sha256":selection["intent_sha256"],"ciphertext":{"algorithm":"m.megolm.v1.aes-sha2",
                    "device_id":ACCOUNT["device_id"],"ciphertext":"fixture","sender_key":"fixture","session_id":"fixture"}}

    app = dispatcher(case_encryption=ChangesWhileEncrypting())
    ref = app.prepare(current[0],MESSAGE)
    with pytest.raises(Rejected):
        arun(app.dispatch(ref))
    assert not mock.puts
    assert Journal(path).case_matrix_delivery(ref.delivery_id,ref.intent_sha256)["state"] == "intent"


def test_a_changed_exact_review_requires_a_new_admission_identity(fixture):
    mock, dispatcher, current, _, path = fixture
    app = dispatcher()
    original = app.prepare(current[0],MESSAGE)
    changed = MESSAGE + " Additional reviewed text."
    current[0]["message_sha256"] = sha256(changed.encode()).hexdigest()
    with pytest.raises(Rejected,match="identity reused"):
        app.prepare(current[0],changed)
    current[0]["admission_id"] = "fresh-review"
    fresh = app.prepare(current[0],changed)
    assert fresh.delivery_id != original.delivery_id
    assert Journal(path).case_matrix_delivery(original.delivery_id,original.intent_sha256)["state"] == "superseded"
    assert not mock.puts


def test_encrypted_dispatch_retains_ciphertext_before_send_and_keeps_it_on_restart(fixture):
    mock, dispatcher, current, _, path = fixture
    mock.encrypted=True
    matrix=dispatcher()._matrix
    matrix.encrypted_case_rooms=frozenset({ROOM})
    calls=[]

    class ApprovedCrypto:
        async def encrypt(self, selection):
            calls.append(selection)
            return {"account":selection["account"],"room_id":ROOM,"transaction_id":selection["transaction_id"],
                    "intent_sha256":selection["intent_sha256"],"ciphertext":{"algorithm":"m.megolm.v1.aes-sha2",
                    "device_id":ACCOUNT["device_id"],"ciphertext":"secure-fixture","sender_key":"sender-key","session_id":"session"}}

    crypto=ApprovedCrypto()
    start=dispatcher(case_encryption=crypto)
    intent=start.prepare(current[0],MESSAGE)
    arun(matrix.connect())
    assert not calls and not mock.puts
    mock.lost=True

    def committed_ciphertext():
        mode,policy_sha256=start._transport(current[0]["route"])
        assert mode=="megolm"
        retained=Journal(path).case_matrix_ciphertext(intent.delivery_id,intent.intent_sha256,policy_sha256)
        assert MESSAGE.encode() not in retained and b"secure-fixture" in retained

    mock.on_put=committed_ciphertext
    with pytest.raises(UnknownOutcome):
        arun(start.dispatch(intent))
    matrix.encrypted_case_rooms=frozenset()
    with pytest.raises(Rejected,match="transport policy differs"):
        arun(dispatcher(case_encryption=crypto).recover(intent))
    matrix.encrypted_case_rooms=frozenset({ROOM})
    with pytest.raises(Rejected,match="qualified crypto port"):
        arun(dispatcher().recover(intent))
    assert len(calls)==len(mock.puts)==1
    assert calls[0]["content"][CASE_DISPATCH_MSGTYPE]["correlation_id"]==intent.correlation_id
    assert arun(dispatcher(case_encryption=crypto).recover(intent))["event_id"]=="$fixture-event-0"
    assert mock.puts[0]==mock.puts[1] and b"/m.room.encrypted/" in mock.puts[0][0]
    assert len(calls)==len(mock.effects)==1


@pytest.mark.parametrize("changed", ["plan", "proposal", "node", "route-revision", "recipient", "response-schema",
                                     "activation", "expired", "revoked"])
def test_changed_owner_scope_blocks_retry_and_unknown_blocks_new_intent(fixture, changed):
    mock, dispatcher, current, now, path = fixture
    application = dispatcher()
    intent = application.prepare(current[0], MESSAGE)
    mock.lost = True
    with pytest.raises(UnknownOutcome):
        arun(application.dispatch(intent))
    if changed == "plan":
        current[0]["plan_ref"] = ref("different-plan", "CasePlan", PLAN_SCHEMA)
    if changed == "proposal":
        current[0]["proposal_ref"] = ref("different-proposal", schema=HANDLING_SCHEMA)
    if changed == "node":
        current[0]["node_sha256"] = "9" * 64
    if changed == "route-revision":
        current[0]["route"]["sender_binding_ref"]["object_revision"] = 2
    if changed == "recipient":
        current[0]["recipient"]["iri"] = "urn:fixture:different-recipient"
    if changed == "response-schema":
        current[0]["route"]["response_schema"]["sha256"] = "8" * 64
    if changed == "activation":
        current[0]["service_store"] = {**ACTIVATED_STORE, "activation_id": "44444444-4444-4444-8444-444444444444"}
    if changed == "expired":
        now[0] = 2000
    if changed == "revoked":
        current[0] = None
    with pytest.raises(Rejected):
        arun(application.recover(intent))
    store = current[0]["service_store"] if changed == "activation" else ACTIVATED_STORE
    now[0], current[0] = 1500, {**scope(), "service_store": store, "admission_id": "new-admission"}
    with pytest.raises(Rejected, match="unresolved"):
        application.prepare(current[0], MESSAGE)
    assert len(mock.puts) == 1
    assert Journal(path).case_matrix_delivery(intent.delivery_id, intent.intent_sha256)["state"] == "unknown"


@pytest.mark.parametrize("changed", ["device", "not-joined", "encrypted", "malformed-encryption",
                                     "no-send", "late-withdrawal", "route-config"])
def test_preflight_blocks_send_before_committing_an_unknown_effect(fixture, changed):
    mock, dispatcher, current, _, path = fixture
    application = dispatcher()
    if changed == "route-config":
        current[0]["route"]["room_id"] = "!different:matrix.example.test"
    intent = application.prepare(current[0], MESSAGE)
    if changed == "device":
        mock.device_id = "DIFFERENT"
    if changed == "not-joined":
        mock.joined = False
    if changed == "encrypted":
        mock.encrypted = True
    if changed == "malformed-encryption":
        mock.invalid_encryption_response = httpx.Response(200, content=b"null")
    if changed == "no-send":
        mock.can_send = False
    if changed == "late-withdrawal":
        mock.late_change = lambda: current.__setitem__(0, None)
    with pytest.raises(Rejected):
        arun(application.dispatch(intent))
    assert mock.puts == []
    assert Journal(path).case_matrix_delivery(intent.delivery_id, intent.intent_sha256)["state"] == "intent"


def test_unqualified_sender_binding_and_changed_authored_content_are_denied(fixture):
    mock, dispatcher, current, _, _ = fixture
    application = dispatcher()
    with pytest.raises(Rejected, match="reviewed content"):
        application.prepare(current[0], "Substituted instructions")
    current[0]["route"]["sender_binding_ref"] = current[0]["route"]["directory_ref"]
    with pytest.raises(Rejected, match="sender-binding"):
        application.prepare(current[0], MESSAGE)
    assert mock.requests == []


def test_only_undispatched_intent_can_be_superseded_by_a_new_owner_admission(fixture):
    mock, dispatcher, current, _, path = fixture
    application = dispatcher()
    original = application.prepare(current[0], MESSAGE)
    current[0] = {**scope(), "admission_id": "new-admission"}
    current[0]["route"]["sender_binding_ref"]["object_revision"] = 2
    replacement = application.prepare(current[0], MESSAGE)
    assert replacement.delivery_id != original.delivery_id and replacement.correlation_id != original.correlation_id
    assert Journal(path).case_matrix_delivery(original.delivery_id, original.intent_sha256)["state"] == "superseded"
    with pytest.raises(Rejected, match="superseded"):
        arun(application.dispatch(original))
    assert mock.puts == []
    assert arun(application.dispatch(replacement))["delivery_id"] == replacement.delivery_id
