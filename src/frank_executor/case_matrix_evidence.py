"""Private, read-only adapters for the Service Case Matrix evidence ports."""

from contextlib import closing
from copy import deepcopy
import os
from pathlib import Path
import re
import sqlite3
import stat

from service_management.errors import ServiceError
from service_management.guarded_contracts import ref_shape
from service_management.semantic_profile import CASE_SCHEMA, ZN

from .case_matrix_dispatch import _hash, _iri, _matrix_id, _text
from .journal import APP_ID, Journal
from .model import Rejected, canonical, decode_json


_RESPONSE_TYPE = "org.zenith.frank.case_response.v1"
_SOURCE_KEYS = {"homeserver_id", "room_id", "event_id"}
_EVENT_KEYS = {"event_id", "room_id", "sender", "type", "origin_server_ts", "content"}


def _admit(authorize, subject, case_ref):
    try:
        case_ref = ref_shape(decode_json(canonical(case_ref)))
    except (ServiceError, ValueError):
        raise PermissionError("Exact Case evidence scope required") from None
    if (not _text(subject, 4096) or case_ref["object_type"] != ZN + "Case"
            or case_ref["schema_id"] != CASE_SCHEMA):
        raise PermissionError("Exact Case evidence scope required")
    _check_authority(authorize, subject, case_ref)
    return case_ref


def _check_authority(authorize, subject, reference):
    if authorize(subject=subject, case_ref=deepcopy(reference)) is not True:
        raise PermissionError("Case evidence read is not authorized")


class FrankCaseAckReader:
    """Read a committed ACK through an owner-selected, existing Frank journal.

    The composition must supply the exact Case read policy for native subjects.
    The journal path never comes from the Service command.
    """

    def __init__(self, journal_path, *, authorize):
        if not callable(authorize):
            raise TypeError("A trusted Case evidence authorizer is required")
        path = Path(journal_path)
        self._path = path.parent.resolve(strict=True) / path.name
        self._identity = self._file_identity()
        self._authorize = authorize

    def _file_identity(self):
        parent = self._path.parent.stat()
        info = self._path.lstat()
        if (parent.st_uid != os.getuid() or parent.st_mode & 0o022
                or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise PermissionError("Case ACK requires a private owner journal")
        return parent.st_dev, parent.st_ino, info.st_dev, info.st_ino

    def _check_file(self):
        if self._file_identity() != self._identity:
            raise PermissionError("The configured Frank journal changed")

    def read_ack(self, *, delivery_id, intent_sha256, subject, case_ref):
        reference = _admit(self._authorize, subject, case_ref)
        if (type(delivery_id) is not str or re.fullmatch(r"case-delivery-[a-f0-9]{64}", delivery_id) is None
                or not _hash(intent_sha256)):
            raise Rejected("An exact Case delivery and intent digest are required")
        self._check_file()
        try:
            with closing(sqlite3.connect(self._path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                if db.execute("PRAGMA application_id").fetchone()[0] != APP_ID:
                    raise PermissionError("The configured file is not a Frank journal")
                value = Journal._read_case_matrix_delivery(db, delivery_id, intent_sha256)
        except sqlite3.Error:
            raise OSError("The Frank journal could not be read") from None
        except (KeyError, TypeError):
            raise Rejected("Invalid retained Case delivery evidence") from None
        self._check_file()
        if value["intent"]["owner_scope"].get("case_ref") != reference:
            raise PermissionError("Case ACK does not belong to the exact authorized Case revision")
        if value["state"] != "acknowledged":
            raise OSError("The exact Case delivery acknowledgement is pending")
        _check_authority(self._authorize, subject, reference)
        return value


class CaseMatrixEventReader:
    """Use the private authenticated provider read, never an intake message body.

    `read_authenticated_event` must use a separately trusted composition channel
    to an owner-selected Matrix session/device. It fetches and, for encrypted
    events, verifies the decryption of the exact original Matrix event. The
    returned outer identity must come from the authenticated provider envelope.
    """

    def __init__(self, *, authorize, read_authenticated_event):
        if not callable(authorize) or not callable(read_authenticated_event):
            raise TypeError("Trusted Matrix evidence and Case authorization ports are required")
        self._authorize = authorize
        self._read_authenticated_event = read_authenticated_event

    def read_event(self, *, source_event, subject, case_ref):
        reference = _admit(self._authorize, subject, case_ref)
        if (type(source_event) is not dict or source_event.keys() != _SOURCE_KEYS
                or not _iri(source_event["homeserver_id"])
                or not _matrix_id(source_event["room_id"], "!")
                or not _matrix_id(source_event["event_id"], "$")):
            raise Rejected("An exact Matrix homeserver, room and event are required")
        source_event = deepcopy(source_event)
        value = self._read_authenticated_event(source_event=deepcopy(source_event), subject=subject,
                                               case_ref=deepcopy(reference))
        value = decode_json(canonical(value))
        if type(value) is not dict or value.keys() != {"homeserver_id", "room_id", "event"}:
            raise Rejected("Invalid authenticated Matrix event evidence")
        event = value["event"]
        if (type(event) is not dict or event.keys() != _EVENT_KEYS or event["type"] != "m.room.message"
                or not _matrix_id(event["sender"], "@") or ":" not in event["sender"]
                or type(event["origin_server_ts"]) is not int or event["origin_server_ts"] <= 0):
            raise Rejected("Invalid authenticated original Matrix message")
        if (value["homeserver_id"] != source_event["homeserver_id"]
                or value["room_id"] != source_event["room_id"] or event["room_id"] != source_event["room_id"]
                or event["event_id"] != source_event["event_id"]):
            raise PermissionError("Authenticated Matrix message differs from its exact selector")
        content = event["content"]
        if (type(content) is not dict or content.keys() != {"msgtype", "m.relates_to", _RESPONSE_TYPE}
                or content["msgtype"] != _RESPONSE_TYPE):
            raise Rejected("The original Matrix message has no Case response projection")
        _check_authority(self._authorize, subject, reference)
        return value
