"""Review-bound Frank manifest verification for Runtime Procedure publication.

Configure explicitly with the digest selected by the operator, qualified adapter
pins, and a source-file snapshot read before entering the Runtime writer. The
verifier has no transport or execution port. A manifest cannot approve itself.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, dataclass
from hashlib import sha256
import re
from types import MappingProxyType

from jsonschema import Draft202012Validator, FormatChecker
from process_runtime.compiler import COMPILED_SCHEMA
from process_runtime.domain import DomainError, Snapshot
from process_runtime.procedure_profile import source_projection
from process_runtime_client.client import RuntimeClientError
from process_runtime_client.procedure_contract import SCHEMA as PROCEDURE_SCHEMA, validate_wire

from .model import Rejected, canonical, decode_json, identity


SCHEMA_ID = "urn:zenith:frank:procedure-execution-manifest:v1"
MANIFEST_KIND = "frank.procedure-execution-manifest.v1"
PIN_GROUPS = ("tools", "skills", "resources", "reviews")
MAX_MANIFEST_BYTES = 1024 * 1024


def _closed(properties):
    return {
        "type": "object", "properties": properties, "required": list(properties),
        "additionalProperties": False,
    }


def _array(item, maximum, minimum=0):
    return {"type": "array", "items": item, "minItems": minimum, "maxItems": maximum,
            "uniqueItems": True}


_DEFS = PROCEDURE_SCHEMA["$defs"]
_ID = deepcopy(_DEFS["id"])
_HASH = {"type": "string", "pattern": "^[a-f0-9]{64}(?![\\s\\S])"}
_PIN = _closed({"id": _ID, "revision": _ID, "sha256": _HASH})
_ARTIFACT = deepcopy(_DEFS["artifact"])
_STEP = _closed({
    "step_id": _ID, "adapter_id": _ID, "worker": _PIN,
    **{name: _array(_PIN, 128) for name in PIN_GROUPS},
    "instruction_files": _array(_ARTIFACT, 64),
})
_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": SCHEMA_ID,
    **_closed({
        "schema": {"const": MANIFEST_KIND}, "source_ref": deepcopy(_DEFS["source_ref"]),
        "source_files": _array(_ARTIFACT, 130, 1), "pin": deepcopy(_DEFS["pin"]),
        "manifest_input": _ID, "steps": _array(_STEP, 1000, 1),
    }),
}
_VALIDATE = Draft202012Validator(_SCHEMA, format_checker=FormatChecker())
_SCHEMA_DIGEST = sha256(canonical(_SCHEMA)).hexdigest()


def procedure_manifest_schema():
    """Portable closed schema. Its canonical UTF-8 bytes supply the returned schema pin."""
    return deepcopy(_SCHEMA)


def _expect(condition, code, detail):
    if not condition:
        raise DomainError(code, detail)


def _digest(value):
    return sha256(value).hexdigest()


def _sha256_pin(value):
    if type(value) is not str or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise Rejected("Expected a lowercase SHA-256 pin")


@dataclass(frozen=True)
class ManifestPin:
    id: str
    revision: str
    sha256: str

    def __post_init__(self):
        identity(self.id)
        identity(self.revision)
        _sha256_pin(self.sha256)


@dataclass(frozen=True)
class TrustedManifestAdapter:
    """Explicit pinned adapter scope selected outside candidate JSON."""
    worker: ManifestPin
    capabilities: frozenset[str]
    roles: frozenset[str]
    tools: frozenset[ManifestPin] = frozenset()
    skills: frozenset[ManifestPin] = frozenset()
    resources: frozenset[ManifestPin] = frozenset()
    reviews: frozenset[ManifestPin] = frozenset()

    def __post_init__(self):
        if type(self.worker) is not ManifestPin:
            raise Rejected("The trusted worker requires an exact pin")
        for name in ("capabilities", "roles"):
            object.__setattr__(self, name, frozenset(identity(value) for value in getattr(self, name)))
        for name in PIN_GROUPS:
            scope = frozenset(getattr(self, name))
            if any(type(pin) is not ManifestPin for pin in scope):
                raise Rejected("Trusted adapter scope requires exact pins")
            object.__setattr__(self, name, scope)


def _file_set(refs):
    return sorted({canonical(ref) for ref in refs})


@dataclass(frozen=True)
class QualifiedProcedureFiles:
    """Immutable evidence of source projection and checked attached bytes."""
    _source: bytes
    _reference: bytes
    _files: tuple[bytes, ...]

    @property
    def references(self):
        """Exact attachment references a reviewed manifest must retain."""
        return [decode_json(ref) for ref in self._files]


def qualify_procedure_files(source, source_ref, read_file):
    """Read each exact owner attachment outside Runtime's publication transaction.

    ``read_file(reference)`` must return raw bytes from an admitted Procedure read.
    The returned snapshot contains references only and performs no further reads.
    """
    try:
        source = decode_json(canonical(source))
        source_ref = decode_json(canonical(source_ref))
        validate_wire(source, "source")
        validate_wire(source_ref, "source_ref")
    except (Rejected, RuntimeClientError):
        raise DomainError("incompatible_version", "Invalid Procedure source or reference") from None
    _expect(source["provenance"]["reconciliation"]["state"] != "unreconciled",
            "not_ready", "Procedure imports require reviewed reconciliation")
    prefix = "urn:zenith:runtime:procedure:"
    suffix = f":{source['namespace']}:{source['procedure_id']}"
    stable_id = source_ref["id"]
    _expect(stable_id.startswith(prefix) and stable_id.endswith(suffix),
            "incompatible_version", "Procedure reference has a different owner binding")
    store_id = stable_id[len(prefix):-len(suffix)]
    _expect(bool(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", store_id)),
            "incompatible_version", "Procedure reference lacks an exact Runtime store")
    expected_ref, projection = source_projection({"store_id": store_id}, source)
    _expect(expected_ref == source_ref, "incompatible_version", "Procedure projection reference changed")
    observed = read_file(deepcopy(source_ref))
    _expect(type(observed) is bytes and observed == projection,
            "incompatible_version", "Retained Procedure projection changed")

    attachments = [source["rendered_document_ref"]]
    for name in ("instruction_refs", "imported_document_refs"):
        attachments.extend(row["artifact"] for row in source[name])
    evidence = source["provenance"]["reconciliation"]["evidence_ref"]
    if evidence is not None:
        attachments.append(evidence)
    files = tuple(_file_set(attachments))
    for encoded in files:
        ref = decode_json(encoded)
        raw = read_file(deepcopy(ref))
        _expect(type(raw) is bytes and len(raw) == ref["byteLength"] and _digest(raw) == ref["sha256"],
                "incompatible_version", "Retained Procedure attachment changed")
    return QualifiedProcedureFiles(canonical(source), canonical(source_ref), files)


class ProcedureManifestVerifier:
    """Pure Runtime manifest callback for one explicitly reviewed candidate digest."""

    def __init__(self, *, reviewed_manifest_sha256, source_files, adapters):
        _sha256_pin(reviewed_manifest_sha256)
        if type(source_files) is not QualifiedProcedureFiles:
            raise Rejected("Qualified Procedure files are required")
        scopes = {identity(name): value for name, value in adapters.items()}
        if any(type(scope) is not TrustedManifestAdapter for scope in scopes.values()):
            raise Rejected("Explicit trusted adapter scope is required")
        self._approved = reviewed_manifest_sha256
        self._source_files = source_files
        self._adapters = MappingProxyType(scopes)

    def __call__(self, *, raw, source, source_ref, compiled, pin):
        _expect(type(raw) is bytes and 0 < len(raw) <= MAX_MANIFEST_BYTES,
                "incompatible_version", "Frank manifest is missing or exceeds the supported bound")
        _expect(_digest(raw) == self._approved, "forbidden", "Frank manifest bytes are unreviewed")
        try:
            manifest = decode_json(raw.decode("utf-8"))
        except (Rejected, UnicodeError):
            raise DomainError("incompatible_version", "Frank manifest is malformed") from None
        try:
            return self._verify_binding(manifest, source, source_ref, compiled, pin)
        except Rejected:
            raise DomainError("incompatible_version", "Frank manifest binding is malformed") from None

    def _verify_binding(self, manifest, source, source_ref, compiled, pin):
        _expect(_VALIDATE.is_valid(manifest), "incompatible_version", "Frank manifest has an unsupported shape")
        _expect(manifest["source_ref"] == source_ref and canonical(source_ref) == self._source_files._reference
                and canonical(source) == self._source_files._source
                and _file_set(manifest["source_files"]) == list(self._source_files._files),
                "incompatible_version", "Frank manifest selects different Procedure source evidence")

        _expect(manifest["pin"] == pin and type(compiled) is dict and compiled.get("schema") == COMPILED_SCHEMA
                and compiled.get("process_id") == pin["process_id"]
                and Snapshot.of(compiled).digest == pin["compilation_hash"],
                "incompatible_version", "Frank manifest selects a different executable compilation")
        input_key = manifest["manifest_input"]
        _expect(compiled["inputs"].get(input_key, {}).get("kind") == "artifact",
                "incompatible_version", "Frank manifest input is not a compiled artifact input")
        binding = {"source": "run_input", "name": input_key}
        covered = {step["step_id"]: step for step in compiled["steps"] if binding in step["bindings"].values()}
        selected = {step["step_id"]: step for step in manifest["steps"]}
        declared = {step for ref in source["instruction_refs"] for step in ref["step_ids"]}
        _expect(len(selected) == len(manifest["steps"]) and selected.keys() == covered.keys()
                and declared <= covered.keys(),
                "incompatible_version", "Frank manifest does not cover the exact declared executable steps")
        for step_id, selection in selected.items():
            instructions = [ref for ref in source["instruction_refs"] if step_id in ref["step_ids"]]
            self._verify_step(selection, covered[step_id], instructions)
        return {"schema_ref": {"id": SCHEMA_ID, "sha256": _SCHEMA_DIGEST},
                "step_ids": tuple(sorted(covered)), "manifest_input": input_key}

    def _verify_step(self, selection, step, instructions):
        scope = self._adapters.get(selection["adapter_id"])
        _expect(scope is not None and selection["worker"] == asdict(scope.worker)
                and set(step["capabilities"]) <= scope.capabilities
                and {ref["role"] for ref in instructions} <= scope.roles,
                "not_ready", "A compiled step has no qualified Frank adapter for its worker and roles")
        resources = {pin["id"] for pin in selection["resources"]}
        required_resources = {name for ref in instructions for name in ref["resource_requirements"]}
        _expect(resources == set(step["resources"]) and required_resources <= resources,
                "not_ready", "A compiled step lacks its exact retained resource pins")
        _expect(_file_set(selection["instruction_files"]) == _file_set(ref["artifact"] for ref in instructions),
                "incompatible_version", "A compiled step points to different retained instructions")
        for name in PIN_GROUPS:
            values = [ManifestPin(**item) for item in selection[name]]
            _expect(len({pin.id for pin in values}) == len(values) and set(values) <= getattr(scope, name),
                    "not_ready", "A compiled step selects an unqualified adapter pin")
