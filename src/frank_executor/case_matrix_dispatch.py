"""Frank-owned Case Matrix intent and provider acknowledgement.

An injected owner reader must authenticate the selected release, handling node,
dispatch admission and current route. These normalized records are private
Frank composition values. They are not Service commands or review evidence.
"""
from dataclasses import dataclass
from hashlib import sha256
import re
from urllib.parse import urlsplit
from uuid import UUID

from service_management.errors import ServiceError
from service_management.guarded_contracts import ref_shape
from service_management.semantic_profile import CASE_SCHEMA, DIRECTORY_SCHEMA, HANDLING_SCHEMA, PLAN_SCHEMA, SOURCE_SCHEMA, ZN

from .integrations.matrix import MatrixAdapter
from .journal import Journal
from .model import Rejected, UnknownOutcome, canonical, decode_json, digest, identity


CASE_DISPATCH_MSGTYPE = "org.zenith.frank.case_dispatch.v1"
_SCOPE_FIELDS = {"service_store", "case_ref", "proposal_ref", "plan_ref", "release_id", "release_sha256",
                 "node_id", "node_sha256", "admission_id", "message_sha256", "recipient", "route"}
_ROUTE_FIELDS = {"route_id", "directory_ref", "sender_binding_ref", "matrix_user_id", "room_id", "homeserver_id",
                 "response_schema", "starts_at_ms", "ends_at_ms"}
_ACCOUNT_FIELDS = {"integration_id", "homeserver", "homeserver_id", "account_id", "device_id"}


def _require(condition, message):
    if not condition:
        raise Rejected(message)


def _object(value, fields, message):
    _require(type(value) is dict and set(value) == fields, message)


def _text(value, limit):
    return type(value) is str and 0 < len(value) <= limit and not any(c.isspace() or ord(c) < 32 for c in value)


def _hash(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _iri(value):
    return _text(value, 4096) and bool(urlsplit(value).scheme)


def _matrix_id(value, prefix):
    return _text(value, 1024) and len(value) > 1 and value.startswith(prefix)


def _scope(value):
    value = decode_json(canonical(value))
    _object(value, _SCOPE_FIELDS, "Exact admitted Case dispatch scope is required")
    store = value["service_store"]
    _object(store, {"store_id", "dataset_epoch", "activation_id"}, "Exact Service Store, dataset and activation are required")
    try:
        _require(all(type(item) is str and str(UUID(item)) == item for item in store.values()),
                 "Invalid Service Store, dataset or activation identity")
        refs = (("case_ref", "Case", CASE_SCHEMA), ("proposal_ref", "Artifact", HANDLING_SCHEMA),
                ("plan_ref", "CasePlan", PLAN_SCHEMA))
        for key, kind, schema in refs:
            ref = ref_shape(value[key])
            _require(ref["store_id"] == store["store_id"] and ref["object_type"] == ZN + kind and ref["schema_id"] == schema,
                     "Case dispatch references have a different owner or role")
        route = value["route"]
        _object(route, _ROUTE_FIELDS, "Exact owner-approved Matrix route is required")
        for key in ("directory_ref", "sender_binding_ref"):
            ref = ref_shape(route[key])
            _require(ref["store_id"] == store["store_id"] and ref["object_type"] == ZN + "Artifact",
                     "Matrix route evidence belongs to a different owner or role")
        _require(route["directory_ref"]["schema_id"] == DIRECTORY_SCHEMA
                 and route["sender_binding_ref"]["schema_id"] == SOURCE_SCHEMA
                 and route["sender_binding_ref"] != route["directory_ref"],
                 "A separate owner sender-binding revision is required")
        recipient = value["recipient"]
        _object(recipient, {"iri", "type"}, "One explicit recipient Entity is required")
        _require(recipient["type"] in {"zn:Entity", "zn:Person", "zn:Agent"} and _iri(recipient["iri"]),
                 "The Matrix recipient must be an explicitly resolved Entity")
        response = route["response_schema"]
        _object(response, {"id", "sha256"}, "An exact response schema pin is required")
        _require(_iri(response["id"]) and _hash(response["sha256"]), "Response schema pin is invalid")
        for key in ("release_id", "node_id", "admission_id"):
            identity(value[key])
        identity(route["route_id"])
        _require(all(_hash(value[key]) for key in ("release_sha256", "node_sha256", "message_sha256")),
                 "Release, node and reviewed message digests are required")
        _require(_matrix_id(route["room_id"], "!") and _matrix_id(route["matrix_user_id"], "@")
                 and ":" in route["matrix_user_id"] and _iri(route["homeserver_id"]),
                 "Matrix route requires an exact homeserver, room and sender")
        start, end = route["starts_at_ms"], route["ends_at_ms"]
        _require(type(start) is int and type(end) is int and 0 < start < end, "Matrix route validity is invalid")
    except (ServiceError, ValueError, TypeError) as error:
        if isinstance(error, Rejected):
            raise
        raise Rejected("Case dispatch scope is malformed") from None
    return value


def _account(value):
    value = decode_json(canonical(value))
    _object(value, _ACCOUNT_FIELDS, "Exact Matrix account and device binding is required")
    identity(value["integration_id"])
    _require(_text(value["homeserver"], 4096), "Case Matrix dispatch requires an explicit HTTPS origin")
    address = urlsplit(value["homeserver"])
    _require(address.scheme == "https" and address.hostname and not address.username and not address.password
             and not address.query and not address.fragment and not address.path,
             "Case Matrix dispatch requires an explicit HTTPS origin")
    _require(_matrix_id(value["account_id"], "@") and ":" in value["account_id"]
             and _iri(value["homeserver_id"]) and _text(value["device_id"], 1024),
             "Case Matrix account or device binding is invalid")
    return value


@dataclass(frozen=True)
class CaseMatrixIntent:
    delivery_id: str
    intent_sha256: str
    correlation_id: str


def build_case_matrix_intent(owner_scope, account, message):
    """Produce immutable review bytes before touching the journal or Matrix."""
    scope, account = _scope(owner_scope), _account(account)
    _require(type(message) is str and 0 < len(message) <= 32_768 and "\0" not in message,
             "Matrix requires bounded reviewed content")
    try:
        message_bytes = message.encode("utf-8")
    except UnicodeError:
        raise Rejected("Reviewed Matrix content is not valid UTF-8") from None
    _require(sha256(message_bytes).hexdigest() == scope["message_sha256"], "Matrix message differs from reviewed content")
    logical_store = {key: scope["service_store"][key] for key in ("store_id", "dataset_epoch")}
    slot = digest({"service_store": logical_store, "case_id": scope["case_ref"]["canonical_id"],
                   "release_id": scope["release_id"], "node_id": scope["node_id"]})
    delivery = "case-delivery-" + digest({"slot": slot, "admission_id": scope["admission_id"]})
    correlation = "case-response-" + digest(delivery)
    content = {"msgtype": CASE_DISPATCH_MSGTYPE, "body": message, CASE_DISPATCH_MSGTYPE: {
        "delivery_id": delivery, "correlation_id": correlation, "case_id": scope["case_ref"]["canonical_id"],
        "release_id": scope["release_id"], "plan_sha256": scope["plan_ref"]["sha256"], "node_id": scope["node_id"],
        "route_id": scope["route"]["route_id"], "response_schema": scope["route"]["response_schema"],
    }}
    return {"schema": "frank.case-matrix-intent.v1", "delivery_id": delivery, "correlation_id": correlation,
            "slot": slot, "owner_scope": scope, "account": account, "message_bytes": canonical(content).decode()}


class CaseMatrixDispatcher:
    def __init__(self, journal, matrix, *, account, current_owner_scope, clock, case_encryption=None):
        _require(type(journal) is Journal and isinstance(matrix, MatrixAdapter) and callable(current_owner_scope)
                 and callable(clock), "Case Matrix dispatch requires configured Journal, Matrix and owner ports")
        _require(case_encryption is None or callable(getattr(case_encryption,"encrypt",None)),
                 "Case Matrix encryption requires the qualified account crypto port")
        self._journal, self._matrix = journal, matrix
        self._account = _account(account)
        self._current_owner_scope, self._clock = current_owner_scope, clock
        self._case_encryption=case_encryption

    def _validate_current(self, expected):
        selector = {key: expected[key] for key in ("service_store", "case_ref", "release_id", "node_id", "admission_id")}
        current = self._current_owner_scope(decode_json(canonical(selector)))
        _require(current is not None and _scope(current) == expected,
                 "The Case release, recipient, or Matrix route is no longer the exact admitted scope")
        route = expected["route"]
        now = self._clock()
        _require(type(now) is int and route["starts_at_ms"] <= now < route["ends_at_ms"]
                 and self._account["homeserver_id"] == route["homeserver_id"],
                 "The exact Matrix route is expired or belongs to a different homeserver")

    def prepare(self, owner_scope, message):
        """Retain the exact current reviewed bytes before connecting to Matrix."""
        intent = build_case_matrix_intent(owner_scope,self._account,message)
        scope = intent["owner_scope"]
        self._validate_current(scope)
        retained=self._journal.retain_case_matrix_intent(intent,transport=self._transport(scope["route"]))
        return CaseMatrixIntent(intent["delivery_id"],retained,intent["correlation_id"])

    async def dispatch(self, reference):
        return await self._send(reference, recovery=False)

    async def recover(self, reference):
        """Explicitly retry only the original unknown Matrix transaction."""
        return await self._send(reference, recovery=True)

    async def _send(self, reference, *, recovery):
        _require(type(reference) is CaseMatrixIntent, "Exact original Case Matrix intent reference is required")
        saved = self._journal.case_matrix_delivery(reference.delivery_id, reference.intent_sha256)
        intent = saved["intent"]
        _require(intent["correlation_id"] == reference.correlation_id and intent["account"] == self._account,
                 "Case Matrix retry changed correlation or account binding")
        scope, route = intent["owner_scope"], intent["owner_scope"]["route"]
        if saved["state"] == "acknowledged":
            self._validate_current(scope)
            return saved["ack"]
        _require(saved["state"] != "superseded", "Case Matrix intent was superseded before dispatch")
        if saved["state"] != ("unknown" if recovery else "intent"):
            raise UnknownOutcome("Case Matrix delivery requires its original explicit recovery selector")
        self._validate_current(scope)
        sending = False
        mode,policy_sha256=self._transport(route)
        self._journal.require_case_matrix_transport(reference.delivery_id,reference.intent_sha256,mode,policy_sha256)
        encrypted=mode=="megolm"
        if encrypted and self._case_encryption is None:
            raise Rejected("Reviewed encrypted Case dispatch requires its qualified crypto port")

        async def seal_ciphertext():
            saved_body=self._journal.case_matrix_ciphertext(reference.delivery_id,reference.intent_sha256,policy_sha256)
            if saved_body is not None:
                self._validate_ciphertext(decode_json(saved_body))
                return saved_body
            if recovery:
                raise Rejected("Original encrypted Case delivery has no retained ciphertext")
            self._validate_current(scope)
            selection={"account":self._account,"route":route,"transaction_id":reference.delivery_id,
                       "intent_sha256":reference.intent_sha256,"content":decode_json(intent["message_bytes"])}
            result=await self._case_encryption.encrypt(decode_json(canonical(selection)))
            _object(result,{"account","room_id","transaction_id","intent_sha256","ciphertext"},"Exact Case ciphertext binding required")
            _require((result["account"],result["room_id"],result["transaction_id"],result["intent_sha256"])
                     ==(self._account,route["room_id"],reference.delivery_id,reference.intent_sha256),
                     "Ciphertext belongs to another account, room, or Case intent")
            self._validate_ciphertext(result["ciphertext"])
            self._validate_current(scope)
            return self._journal.case_matrix_ciphertext(reference.delivery_id,reference.intent_sha256,policy_sha256,
                                                        ciphertext=result["ciphertext"])

        def before_send():
            nonlocal sending
            self._validate_current(scope)
            if not recovery and not self._journal.begin_case_matrix_dispatch(reference.delivery_id, reference.intent_sha256):
                raise UnknownOutcome("Original Case Matrix delivery was already dispatched")
            sending = True

        try:
            event = await self._matrix._send_case_message(self._account, route, transaction_id=reference.delivery_id,
                content=intent["message_bytes"].encode(), before_send=before_send,seal_ciphertext=seal_ciphertext if encrypted else None)
            ack = {"schema": "frank.case-matrix-ack.v1", "delivery_id": reference.delivery_id,
                   "correlation_id": reference.correlation_id, "intent_sha256": reference.intent_sha256,
                   "homeserver_id": route["homeserver_id"], "room_id": route["room_id"], "event_id": event}
            self._journal.acknowledge_case_matrix_delivery(reference.delivery_id, reference.intent_sha256, ack)
        except Exception:
            if sending:
                raise UnknownOutcome("Original Case Matrix delivery awaits an exact acknowledgement") from None
            raise
        return ack

    def _validate_ciphertext(self,value):
        fields={"algorithm","ciphertext","device_id","sender_key","session_id"}
        _object(value,fields,"Case cipher output requires only exact Megolm event content")
        _require(value["algorithm"]=="m.megolm.v1.aes-sha2" and value["device_id"]==self._account["device_id"]
                 and _text(value["ciphertext"],196_608) and _text(value["sender_key"],256) and _text(value["session_id"],256),
                 "Case cipher output is invalid for the reviewed device")

    def _transport(self,route):
        mode="megolm" if route["room_id"] in self._matrix.encrypted_case_rooms else "plaintext"
        return mode,digest({"mode":mode,"account":self._account,"route":route})
