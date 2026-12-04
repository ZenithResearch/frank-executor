"""Explicit owner-qualified Matrix Case preparation, dispatch and recovery."""

from __future__ import annotations

import argparse
import asyncio
from contextlib import closing
import os
import socket
import sqlite3
import stat
from time import monotonic, time

import httpx

from .case_matrix_dispatch import CaseMatrixDispatcher, CaseMatrixIntent, build_case_matrix_intent
from .integrations.matrix import MatrixAdapter
from .journal import APP_ID, Journal
from .model import Rejected, UnknownOutcome, canonical, decode_json, digest
from .wallet_authority import _pinned_file
from .workspace_cli import path, pin, private_directory

ADMISSION = "service.case-matrix-dispatch-admission.read.v1"
ENCRYPTION = "zenith.hub-case-matrix-dispatch-encrypt.v1"
_OWNER_FIELDS = {"schema", "expires_at_ms", "journal", "review_id", "transaction_id", "intent_sha256",
                 "token_file", "token_sha256", "admission", "encryption"}


def _require(condition, message):
    if not condition:
        raise Rejected(message)


def _identity(selected, kind, mode):
    private_directory(selected.parent)
    info = selected.lstat()
    _require(kind(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode,
             "Matrix Case owner path is unsafe")
    return info.st_dev, info.st_ino


class _PrivatePort:
    def __init__(self, value, *, timeout=10):
        _require(type(value) is dict and value.keys() == {"socket","capability_file","capability_sha256"},
                 "Exact private Matrix Case port selection is required")
        self.socket, self.capability = path(value["socket"]), path(value["capability_file"])
        self.capability_sha256 = pin(value["capability_sha256"])
        self.timeout = timeout
        _require(self.socket.parent == self.capability.parent and self.socket != self.capability
                 and len(os.fsencode(self.socket)) <= 100, "Invalid private Matrix Case socket")

    def call(self, request):
        capability_identity = _identity(self.capability,stat.S_ISREG,0o600)
        capability = _pinned_file(self.capability,self.capability_sha256,64).decode("ascii")
        pin(capability)
        socket_identity = _identity(self.socket,stat.S_ISSOCK,0o600)
        deadline = monotonic()+self.timeout
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout)
                connection.connect(os.fspath(self.socket))
                _require(_identity(self.socket,stat.S_ISSOCK,0o600) == socket_identity,"Matrix Case owner socket changed")
                connection.sendall(canonical({**request,"capability":capability}))
                connection.shutdown(socket.SHUT_WR)
                body = bytearray()
                while True:
                    remaining = deadline-monotonic()
                    _require(remaining>0,"Matrix Case owner read timed out")
                    connection.settimeout(remaining)
                    block = connection.recv(min(8192,262145-len(body)))
                    if not block:
                        break
                    body.extend(block)
                    _require(len(body)<=262144,"Matrix Case owner reply exceeds limit")
        except OSError:
            raise Rejected("Private Matrix Case owner port is unavailable") from None
        _require(_identity(self.socket,stat.S_ISSOCK,0o600)==socket_identity
                 and _identity(self.capability,stat.S_ISREG,0o600)==capability_identity,
                 "Matrix Case owner socket or capability changed")
        _pinned_file(self.capability,self.capability_sha256,64)
        return decode_json(bytes(body))


def _original(journal_path, reference):
    identity = _identity(journal_path,stat.S_ISREG,0o600)
    try:
        with closing(sqlite3.connect(journal_path.as_uri()+"?mode=ro",uri=True,timeout=5)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            _require(connection.execute("PRAGMA application_id").fetchone()[0]==APP_ID,"Matrix Case selected journal is not Frank owned")
            value = Journal._read_case_matrix_delivery(connection,reference.delivery_id,reference.intent_sha256)
    except (sqlite3.Error,KeyError,TypeError):
        raise Rejected("Original Case Matrix dispatch is unavailable") from None
    _require(_identity(journal_path,stat.S_ISREG,0o600)==identity,"Matrix Case journal changed")
    return value


async def dispatch_reviewed(action, review_file, review_sha256, *, client, clock=lambda: int(time()*1000)):
    _require(action in ("prepare","dispatch","recover"),"Unsupported Matrix Case action")
    review_path, review_pin = path(review_file), pin(review_sha256)

    def review():
        value = decode_json(_pinned_file(review_path,review_pin,65536))
        _require(type(value) is dict and value.keys()==_OWNER_FIELDS and value["schema"]=="frank.case-matrix-dispatch-selection.v1"
                 and type(value["expires_at_ms"]) is int and clock()<value["expires_at_ms"],
                 "Exact current Matrix Case selection is required")
        return value

    configured = review()
    locator = {key:configured[key] for key in ("review_id","transaction_id","intent_sha256")}
    admission = _PrivatePort(configured["admission"])

    def admitted():
        _require(review()==configured,"Matrix Case selection changed")
        result = admission.call({"schema":ADMISSION,**locator})
        _require(type(result) is dict and result.keys()=={"schema","review_id","intent","intent_sha256","mode"}
                 and result["schema"]=="service.case-matrix-dispatch-admission.result.v1" and result["review_id"]==locator["review_id"]
                 and result["intent_sha256"]==locator["intent_sha256"] and result["mode"] in ("megolm","plaintext")
                 and digest(result["intent"])==locator["intent_sha256"] and review()==configured,
                 "Current Service owner did not admit the exact Matrix Case intent")
        return result

    selected = admitted()
    intent, mode = selected["intent"], selected["mode"]
    owner_scope, account = intent["owner_scope"],intent["account"]
    route, message = owner_scope["route"],decode_json(intent["message_bytes"])["body"]
    _require(intent==build_case_matrix_intent(owner_scope,account,message)
             and intent["delivery_id"]==locator["transaction_id"],"Reviewed Matrix Case intent does not match its exact bytes")
    ref = CaseMatrixIntent(intent["delivery_id"],locator["intent_sha256"],intent["correlation_id"])

    def owner_scope_for(selector):
        current = admitted()
        keys = ("service_store","case_ref","release_id","node_id","admission_id")
        if current!=selected or selector!={key:owner_scope[key] for key in keys}:
            return None
        if action!="prepare":
            secret("secret:reviewed-case-matrix")
        return owner_scope

    journal_path = path(configured["journal"])
    if action != "prepare":
        saved = _original(journal_path,ref)
        _require(saved["intent"]==intent,"Original Matrix Case intent changed")
        if saved["state"]=="acknowledged":
            _require(admitted()==selected,"Reviewed Matrix Case intent ended before ACK recovery")
            return {"status":"acknowledged","ack":saved["ack"]}
        if saved["state"] != ("unknown" if action=="recover" else "intent"):
            raise UnknownOutcome("Matrix Case delivery requires its original dispatch or recovery selection")

    private_directory(journal_path.parent)
    if journal_path.exists() or journal_path.is_symlink():
        _identity(journal_path,stat.S_ISREG,0o600)
    _require((mode=="megolm")==(configured["encryption"] is not None),"Matrix Case crypto port differs from the reviewed mode")
    encryption = _PrivatePort(configured["encryption"],timeout=60) if mode=="megolm" else None

    class Crypto:
        async def encrypt(self, selection):
            value = await asyncio.to_thread(encryption.call,{"schema":ENCRYPTION,"review_id":locator["review_id"],"selection":selection})
            _require(type(value) is dict and value.keys()=={"schema","result"}
                     and value["schema"]=="zenith.hub-case-matrix-dispatch-encryption-result.v1",
                     "Reviewed Hub Matrix device did not seal the exact Case intent")
            return value["result"]

    def secret(ref):
        _require(ref=="secret:reviewed-case-matrix" and review()==configured,"Matrix credential selection changed")
        token = _pinned_file(path(configured["token_file"]),pin(configured["token_sha256"]),16384).decode("utf-8")
        _require(token and not any(char.isspace() or ord(char)<32 for char in token),"Invalid reviewed Matrix credential")
        return token

    matrix = MatrixAdapter(account["integration_id"],{"homeserver":account["homeserver"],"account_id":account["account_id"],
        "token_ref":"secret:reviewed-case-matrix","routes":{route["route_id"]:{"room_id":route["room_id"],"sender_id":route["matrix_user_id"]}}},
        client=client,secret_resolver=secret,encrypted_case_rooms=(route["room_id"],) if encryption else ())
    dispatcher = CaseMatrixDispatcher(Journal(journal_path),matrix,account=account,current_owner_scope=owner_scope_for,
                                      clock=clock,case_encryption=Crypto() if encryption else None)
    if action=="prepare":
        _require(dispatcher.prepare(owner_scope,message)==ref,"Matrix Case prepared an unexpected intent")
        return {"status":"prepared","delivery_id":ref.delivery_id,"intent_sha256":ref.intent_sha256,"correlation_id":ref.correlation_id}
    _require(admitted()==selected,"Reviewed Matrix Case scope changed before provider connection")
    await matrix.connect()
    try:
        ack = await (dispatcher.recover(ref) if action=="recover" else dispatcher.dispatch(ref))
    finally:
        await matrix.close()
    return {"status":"acknowledged","ack":ack}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Dispatch one already reviewed Matrix Case intent")
    parser.add_argument("action",choices=("prepare","dispatch","recover"))
    parser.add_argument("--selection",required=True)
    parser.add_argument("--selection-sha256",required=True)
    args = parser.parse_args(argv)

    async def run():
        async with httpx.AsyncClient(trust_env=False,follow_redirects=False) as client:
            return await dispatch_reviewed(args.action,args.selection,args.selection_sha256,client=client)

    try:
        result = asyncio.run(run())
    except UnknownOutcome:
        print('{"status":"unknown","error":"matrix_case_original_outcome_unknown"}')
        return 3
    except (Rejected,OSError,ValueError,TypeError,KeyError):
        print('{"status":"denied","error":"matrix_case_dispatch_denied"}')
        return 2
    print(canonical(result).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
