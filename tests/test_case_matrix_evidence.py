from copy import deepcopy
import sqlite3

import pytest

from conftest import arun
from frank_executor.case_matrix_evidence import CaseMatrixEventReader, FrankCaseAckReader
from frank_executor.journal import Journal
from frank_executor.model import Rejected
from test_case_matrix_dispatch import ACCOUNT, MESSAGE, ROOM, SENDER, fixture, scope


SUBJECT = "urn:fixture:case-evidence-reader"
RESPONSE = "org.zenith.frank.case_response.v1"
CASE_REF = scope()["case_ref"]
SELECTOR = {"homeserver_id": ACCOUNT["homeserver_id"], "room_id": ROOM, "event_id": "$fixture-response"}


def authorize(*, subject, case_ref):
    return subject == SUBJECT and case_ref == CASE_REF


def ack_key(intent):
    return {"delivery_id": intent.delivery_id, "intent_sha256": intent.intent_sha256,
            "subject": SUBJECT, "case_ref": CASE_REF}


def test_ack_reader_checks_exact_authorization_and_uses_existing_journal_read_only(fixture):
    mock, dispatcher, current, _, path = fixture
    app = dispatcher()
    intent = app.prepare(current[0], MESSAGE)
    reader = FrankCaseAckReader(path, authorize=authorize)
    with pytest.raises(OSError, match="pending"):
        reader.read_ack(**ack_key(intent))

    ack = arun(app.dispatch(intent))
    original_bytes = path.read_bytes()
    evidence = reader.read_ack(**ack_key(intent))
    assert set(evidence) == {"intent", "state", "ack"}
    assert evidence["state"] == "acknowledged" and evidence["ack"] == ack
    assert evidence["intent"]["owner_scope"]["case_ref"] == CASE_REF
    assert path.read_bytes() == original_bytes and len(mock.puts) == 1

    with pytest.raises(PermissionError):
        reader.read_ack(**(ack_key(intent) | {"subject": "urn:fixture:unauthorized"}))
    with pytest.raises(PermissionError, match="Case revision"):
        FrankCaseAckReader(path, authorize=lambda **_: True).read_ack(
            **(ack_key(intent) | {"case_ref": CASE_REF | {"object_revision": 2}}))
    with pytest.raises(Rejected):
        reader.read_ack(**(ack_key(intent) | {"intent_sha256": "0" * 64}))


def test_ack_reader_observes_a_committed_wal_and_refuses_tampered_ack(fixture):
    _, dispatcher, current, _, path = fixture
    app = dispatcher()
    intent = app.prepare(current[0], MESSAGE)
    with Journal(path).connection() as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        arun(app.dispatch(intent))
        reader = FrankCaseAckReader(path, authorize=authorize)
        assert reader.read_ack(**ack_key(intent))["ack"]["event_id"] == "$fixture-event-0"
        writer.execute("UPDATE case_matrix_dispatches SET ack_sha256=?", ("0" * 64,))
        writer.commit()
        with pytest.raises(Rejected, match="digest mismatch"):
            reader.read_ack(**ack_key(intent))


def test_ack_reader_refuses_missing_foreign_symlink_and_replaced_journals(tmp_path):
    path = tmp_path / "frank.sqlite"
    with pytest.raises(FileNotFoundError):
        FrankCaseAckReader(path, authorize=authorize)
    assert not path.exists()

    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE other_owner (id PRIMARY KEY)")
    path.chmod(0o600)
    reader = FrankCaseAckReader(path, authorize=authorize)
    read = {"delivery_id": "case-delivery-" + "1" * 64, "intent_sha256": "2" * 64,
            "case_ref": CASE_REF, "subject": SUBJECT}
    with pytest.raises(PermissionError, match="not a Frank journal"):
        reader.read_ack(**read)

    path.rename(tmp_path / "original.sqlite")
    Journal(path)
    with pytest.raises(PermissionError, match="changed"):
        reader.read_ack(**read)
    link = tmp_path / "alias.sqlite"
    link.symlink_to(path)
    with pytest.raises(PermissionError, match="private owner journal"):
        FrankCaseAckReader(link, authorize=authorize)


def observation():
    return {"homeserver_id": SELECTOR["homeserver_id"], "room_id": ROOM, "event": {
        "room_id": ROOM, "event_id": SELECTOR["event_id"], "origin_server_ts": 1500, "sender": SENDER,
        "type": "m.room.message", "content": {"msgtype": RESPONSE, "m.relates_to": {
            "m.in_reply_to": {"event_id": "$fixture-event-0"}}, RESPONSE: {"result": "fixture"}},
    }}


def test_matrix_reader_passes_exact_case_scope_to_the_authenticated_provider():
    calls = []
    expected = observation()

    def fetch(**request):
        calls.append(request)
        return expected

    reader = CaseMatrixEventReader(authorize=authorize, read_authenticated_event=fetch)
    request = {"source_event": SELECTOR, "subject": SUBJECT, "case_ref": CASE_REF}
    with pytest.raises(PermissionError):
        reader.read_event(**(request | {"subject": "urn:fixture:wrong-reader"}))
    with pytest.raises(Rejected):
        reader.read_event(**(request | {"source_event": SELECTOR | {"event": observation()}}))
    assert not calls
    assert reader.read_event(**request) == expected
    assert calls == [request]


@pytest.mark.parametrize("field,substitution,error", [
    ("room_id", "!other:matrix.example.test", PermissionError),
    ("event_id", "$other-id", PermissionError),
    ("sender", {"id": SENDER}, Rejected),
    ("type", "m.room.encrypted", Rejected),
    ("unsigned", {"redacted_because": {}}, Rejected),
    ("state_key", "", Rejected),
    ("content", {"msgtype": "m.text", "body": SENDER}, Rejected),
])
def test_matrix_reader_rejects_changed_selector_and_unqualified_provider_values(field, substitution, error):
    value = deepcopy(observation())
    value["event"][field] = substitution
    reader = CaseMatrixEventReader(authorize=authorize, read_authenticated_event=lambda **_: value)
    with pytest.raises(error):
        reader.read_event(source_event=SELECTOR, subject=SUBJECT, case_ref=CASE_REF)
