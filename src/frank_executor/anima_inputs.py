"""Source qualification of historical Anima input bindings and prior outputs."""
from __future__ import annotations

from hashlib import sha256

from process_runtime.compiler import compile_draft
from process_runtime.domain import DomainError
from process_runtime.receipt_verifier import verify_receipt

from frank_review_adapter.local_ports import RuntimeArtifacts, RuntimeClaims

from .model import Binding, Rejected, canonical, decode_json, digest
from .provider_input import RuntimeInputHydrator


ORIGINAL_SOP_SHA256 = "58acbfb55053d6a1cdd0f660367a60f955b280c147562699e34ee42e3a0acd70"
HISTORICAL_DRAFT_SHA256 = "954ff6f98d5230fb1a766669492eb1a5320040c722a247e3d23f104fa3f8b451"
HISTORICAL_COMPILED_SHA256 = "d48fea5af7eeff27abad875f2b07e19438934167dec336f5901ab9db88a4eb16"
HISTORICAL_COMPILATION_HASH = "1b4848c714775871a7b1cee4b04d73e43994e30838ec5a312ea10993d0b07ee2"
RETAINED_INTAKE_SHA256 = "dbc6d1d0b062aab9dadcae44b7fb337eb8ed57964f54d513b7b9c46e0542ec33"
LATER_ADAPTER_STEPS = frozenset(("research-market", "research-visual", "develop-strategy",
                                 "develop-system", "roundtable-review", "package-deliverables"))
COMMON_PROVIDER_INPUTS = ("organization_name", "reviewed_brief", "reference_manifest")
TEXT_MEDIA = frozenset(("application/json", "text/markdown", "text/plain"))


def _exact_bytes(raw, expected, name):
    if type(raw) is not bytes or sha256(raw).hexdigest() != expected:
        raise Rejected(f"Retained Anima {name} bytes differ from their source pin")


class HistoricalAnimaBindings:
    """Derive a qualification draft solely from the retained legacy executable."""

    def __init__(self, sop, draft, historical_compiled):
        _exact_bytes(sop, ORIGINAL_SOP_SHA256, "SOP")
        _exact_bytes(draft, HISTORICAL_DRAFT_SHA256, "draft")
        _exact_bytes(historical_compiled, HISTORICAL_COMPILED_SHA256, "compilation")
        candidate = decode_json(draft)
        try:
            original = compile_draft(candidate)
            if (original.compilation_hash != HISTORICAL_COMPILATION_HASH
                    or original.snapshot.value != decode_json(historical_compiled)):
                raise Rejected("Runtime compiler differs from the retained historical Anima graph")
            for step in candidate["steps"]:
                if step["step_id"] not in LATER_ADAPTER_STEPS:
                    continue
                for name in COMMON_PROVIDER_INPUTS:
                    binding = {"name": name, "source": "run_input"}
                    if name in step["bindings"] and step["bindings"][name] != binding:
                        raise Rejected("Historical common input has a different binding")
                    step["bindings"].setdefault(name, binding)
                    step["inputs"].setdefault(name, candidate["inputs"][name])
            compiled = compile_draft(candidate)
        except DomainError as error:
            raise Rejected("Runtime rejected the exact Anima input qualification graph") from error
        self._draft = canonical(candidate)
        self._compiled = canonical(compiled.snapshot.value)

    @property
    def draft(self):
        return decode_json(self._draft)

    @property
    def compiled(self):
        return decode_json(self._compiled)

    @property
    def compilation_hash(self):
        return sha256(self._compiled).hexdigest()


def inspect_retained_intake(raw):
    """The selected request proves transport shape and preserves the review gates."""
    _exact_bytes(raw, RETAINED_INTAKE_SHA256, "intake")
    request = decode_json(raw)
    brief = request["brief"]
    if sha256(canonical(brief["values"])).hexdigest() != brief["content_hash"]:
        raise Rejected("Retained Anima brief content differs from its review digest")
    return {
        "request_id": request["request_id"],
        "brief_revision": brief["revision"],
        "brief_content_hash": brief["content_hash"],
        "reference_count": len(request["references"]),
        "missing_evidence": (
            "explicit_no_visual_reference_disposition",
            "reviewed_brief_readiness_and_pre_build_approval",
        ),
    }


class AnimaClaimInputReader:
    """Read and verify input evidence for the selected qualification graph."""

    def __init__(self, contract: HistoricalAnimaBindings, claims: RuntimeClaims):
        if not isinstance(contract, HistoricalAnimaBindings) or not isinstance(claims, RuntimeClaims):
            raise Rejected("Exact Anima source and Runtime claim reader required")
        self.contract = contract
        self.claims = claims
        self.artifacts = RuntimeArtifacts(claims.gateway)
        self.common = RuntimeInputHydrator(self.artifacts)

    async def _committed_outputs(self, run, version, step_id):
        rows = [item for item in run["steps"] if item["step_id"] == step_id]
        if len(rows) != 1 or rows[0]["state"] != "succeeded":
            raise Rejected("Anima source step has no unique succeeded attempt")
        step = rows[0]
        if step["run_id"] != run["run_id"]:
            raise Rejected("Anima source step belongs to a different run")
        binding = Binding(run["run_id"], step_id, step["attempt_id"], step["fence"])
        selector = {name: value for name, value in binding.json().items() if name != "fence"}
        attempt = await self.claims.gateway.query("attempt.get", selector)
        output = await self.claims.gateway.query("output.get", selector)
        expected_output = "output-" + binding.attempt_id
        expected_receipt = "receipt-" + binding.attempt_id
        if (attempt.get("current") is not True or attempt.get("state") != "succeeded"
                or any(attempt.get(field) != value for field, value in binding.json().items())
                or output.get("output_id") != expected_output
                or output.get("receipt_id") != expected_receipt):
            raise Rejected("Anima source output does not match the current terminal attempt")
        receipt = await self.claims.gateway.query("receipt.get", {"receipt_id": expected_receipt})
        try:
            verify_receipt(receipt, version=version, attempt=attempt, output=output)
        except (DomainError, KeyError, TypeError, ValueError) as error:
            raise Rejected("Anima source output failed Runtime receipt verification") from error
        return output

    async def inspect(self, work):
        try:
            return await self._inspect(decode_json(canonical(work)))
        except Rejected:
            raise
        except (KeyError, TypeError, ValueError) as error:
            raise Rejected("Anima claim or prior-output evidence is malformed") from error

    async def _inspect(self, work):
        binding = Binding.read(work["binding"])
        if binding.step_id not in LATER_ADAPTER_STEPS:
            raise Rejected("Anima step is outside the six historical automated bindings")
        observation = await self.claims.check(work)
        run, version = observation["run"], observation["published_version"]
        if (version["pin"]["compilation_hash"] != self.contract.compilation_hash
                or run["run_id"] != binding.run_id
                or observation["work_sha256"] != digest(work)):
            raise Rejected("Runtime claim differs from the exact Anima qualification graph")
        step = next(row for row in version["compiled"]["steps"] if row["step_id"] == binding.step_id)
        inputs = work["inputs"]
        if any(inputs[name] != run["inputs"][name] for name in COMMON_PROVIDER_INPUTS):
            raise Rejected("Anima provider input differs from the retained run input")
        if binding.step_id == "package-deliverables" and inputs["approved"] is not True:
            raise Rejected("Anima packaging requires the retained human approval output")

        prior, commits = {}, {}
        for input_name, source in sorted(step["bindings"].items()):
            if source["source"] != "step_output":
                continue
            producer = source["step_id"]
            if producer not in commits:
                commits[producer] = await self._committed_outputs(run, version, producer)
            commit = commits[producer]
            value = commit["outputs"][source["name"]]
            if canonical(value) != canonical(inputs[input_name]):
                raise Rejected("Anima claimed input differs from the committed source output")
            entry = {"source_step_id": producer, "source_output": source["name"],
                     "attempt_id": commit["attempt_id"], "actor_id": commit["actor_id"],
                     "fence": commit["fence"],
                     "receipt_id": commit["receipt_id"], "output_id": commit["output_id"],
                     "output_digest": commit["output_digest"], "value": value}
            if step["inputs"][input_name] == {"kind": "artifact"}:
                if (value["media_type"] not in TEXT_MEDIA
                        or input_name == "approval_record" and value["media_type"] != "text/markdown"):
                    raise Rejected("Unsupported Anima prior-output artifact type")
                entry["content_utf8"] = (await self.artifacts.read(value)).decode("utf-8")
            prior[input_name] = entry

        common = await self.common.hydrate(work)
        # Prove the input selection under a still-current claim after the reads.
        after = await self.claims.check(work)
        retained_steps = [row for row in run["steps"] if row["step_id"] in commits]
        current_steps = [row for row in after["run"]["steps"] if row["step_id"] in commits]
        if (any(after[name] != observation[name] for name in ("attempt", "published_version", "work_sha256"))
                or current_steps != retained_steps or after["run"]["inputs"] != run["inputs"]):
            raise Rejected("Anima claim changed while reading prior outputs")
        return {"binding": binding.json(), "pin": version["pin"], "provider_input": common.value,
                "attachments": common.attachments, "prior_outputs": prior}
