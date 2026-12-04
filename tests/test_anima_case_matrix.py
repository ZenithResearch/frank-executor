"""Both Anima role previews reach Frank's real reviewed Matrix prepare path."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from socketserver import StreamRequestHandler, UnixStreamServer
from tempfile import TemporaryDirectory
from threading import Thread

import httpx
import pytest

from frank_executor.anima_case_matrix import prepare_reviewed, review_intent
from frank_executor.anima_seat_sources import NARRATIVE, QA
from frank_executor.journal import Journal
from frank_executor.model import Rejected, canonical, decode_json, digest

from conftest import arun
from test_anima_seats import RoleFixture, retained_sources
from test_case_matrix_dispatch import ACCOUNT, fixture as matrix_fixture


def private_json(path, value):
    raw = canonical(value)
    path.write_bytes(raw)
    path.chmod(0o600)
    return sha256(raw).hexdigest()


@pytest.mark.parametrize("role, entity", [(NARRATIVE, "zn:Person"), (QA, "zn:Agent")])
def test_qualified_role_uses_exact_reviewed_intent(role, entity, matrix_fixture, retained_sources):
    fixture = RoleFixture(role, entity, matrix_fixture, retained_sources)
    intent = review_intent(fixture.adapter, role, fixture.selector, ACCOUNT)
    expected_digest = digest(intent)
    approval, capability = "approved-fixture", "b" * 64
    readbacks = []

    class HandleAdmission(StreamRequestHandler):
        def handle(self):
            request = decode_json(self.rfile.read())
            readbacks.append(request)
            self.wfile.write(canonical({
                "schema": "service.case-matrix-dispatch-admission.result.v1",
                "review_id": approval, "intent": intent,
                "intent_sha256": expected_digest, "mode": "plaintext",
            }))

    def reject_network(_):
        pytest.fail("Role preview and preparation must stay offline")

    with TemporaryDirectory(prefix="q1-seat-", dir=Path("/tmp").resolve()) as root:
        root = Path(root)
        source = root / "owner.sock"
        capability_file = root / "owner.cap"
        capability_file.write_text(capability, encoding="ascii")
        capability_file.chmod(0o600)
        journal = root / "frank.db"
        selection = root / "review.json"
        config = {
            "schema": "frank.case-matrix-dispatch-selection.v1", "expires_at_ms": 1900,
            "review_id": approval, "transaction_id": intent["delivery_id"], "intent_sha256": expected_digest,
            "journal": str(journal), "token_file": str(root / "unused-token"), "token_sha256": "c" * 64,
            "admission": {"socket": str(source), "capability_file": str(capability_file),
                          "capability_sha256": sha256(capability.encode()).hexdigest()},
            "encryption": None,
        }

        async def prepare(pin):
            async with httpx.AsyncClient(transport=httpx.MockTransport(reject_network)) as client:
                return await prepare_reviewed(fixture.adapter, role, fixture.selector, ACCOUNT,
                                              str(selection), pin, client=client, clock=lambda: 1500)

        with UnixStreamServer(str(source), HandleAdmission) as owner:
            source.chmod(0o600)
            thread = Thread(target=owner.serve_forever, daemon=True)
            thread.start()
            try:
                foreign = deepcopy(config)
                foreign["intent_sha256"] = "d" * 64
                with pytest.raises(Rejected, match="Owner approval differs"):
                    arun(prepare(private_json(selection, foreign)))
                assert not journal.exists() and not readbacks

                chosen = arun(prepare(private_json(selection, config)))
                saved = Journal(journal).case_matrix_delivery(chosen.intent.delivery_id, chosen.intent.intent_sha256)
                assert saved["state"] == "intent" and saved["intent"] == intent
                assert readbacks == [{
                    "schema": "service.case-matrix-dispatch-admission.read.v1", "review_id": approval,
                    "transaction_id": intent["delivery_id"], "intent_sha256": expected_digest,
                    "capability": capability,
                }] * 2
                assert fixture.matrix.requests == fixture.matrix.puts == []
            finally:
                owner.shutdown()
                thread.join(timeout=5)
