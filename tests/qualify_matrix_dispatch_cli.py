"""Run the Frank entrypoint with a disposable Matrix transport and real owner sockets."""

import asyncio
from pathlib import Path
import sys

import httpx

from frank_executor.case_matrix_cli import dispatch_reviewed
from frank_executor.model import Rejected, UnknownOutcome, canonical, decode_json


async def run(action, selection, pin, tracker):
    state = decode_json(tracker.read_bytes())
    encryption_reads = 0

    def transport(request):
        nonlocal encryption_reads
        assert request.url.host == "matrix-d1.example.test"
        assert request.headers["authorization"] == "Bearer fixture-not-a-credential"
        locator = request.url.path
        state["calls"].append(request.method)
        if locator.endswith("/account/whoami"):
            return httpx.Response(200,json={"user_id":"@reviewer:example.test","device_id":"HUBCHAT"})
        if "/state/m.room.member/" in locator:
            return httpx.Response(200,json={"membership":"join"})
        if locator.endswith("/state/m.room.encryption"):
            encryption_reads += 1
            if state["late_plain"] and encryption_reads >= 3:
                return httpx.Response(404,json={"errcode":"M_NOT_FOUND"})
            return httpx.Response(200,json={"algorithm":"m.megolm.v1.aes-sha2"})
        if locator.endswith("/state/m.room.power_levels"):
            return httpx.Response(200,json={"events_default":0})
        assert request.method == "PUT" and "/send/m.room.encrypted/" in locator
        payload = request.content.decode()
        state["puts"].append({"path":locator,"ciphertext":payload})
        event = state["events"].setdefault(locator,"$fixture-outbound-ack")
        if state["lost"]:
            state["lost"] = False
            raise httpx.ReadTimeout("fixture response lost after committing",request=request)
        return httpx.Response(200,json={"event_id":event})

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(transport),trust_env=False) as client:
            result = await dispatch_reviewed(action,selection,pin,client=client)
    except UnknownOutcome:
        result = {"status":"unknown"}
    except Rejected:
        result = {"status":"denied"}
    finally:
        tracker.write_bytes(canonical(state))
    print(canonical(result).decode())


if __name__ == "__main__":
    asyncio.run(run(*sys.argv[1:4],Path(sys.argv[4])))
