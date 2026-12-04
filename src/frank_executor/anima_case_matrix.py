"""Use Frank's reviewed Matrix preparation with separately qualified Anima inputs."""
from time import time

from .anima_seats import AnimaSeatAdapter, PreparedAnimaSeat
from .case_matrix_cli import dispatch_reviewed
from .case_matrix_dispatch import CaseMatrixIntent, build_case_matrix_intent
from .model import Rejected, canonical, decode_json, digest
from .wallet_authority import _pinned_file
from .workspace_cli import path, pin


def review_intent(adapter, role, selector, account):
    """Return the exact candidate for owner review without writing the journal."""
    if not isinstance(adapter, AnimaSeatAdapter):
        raise Rejected("Anima Matrix preparation requires the selected role adapter")
    scope, message, _, _ = adapter._qualify(role, selector)
    return build_case_matrix_intent(scope, account, message)


async def prepare_reviewed(
    adapter, role, selector, account, selection_file, selection_sha256, *,
    client, clock=lambda: int(time() * 1000),
):
    """Prepare the already approved intent through Frank's normal Matrix entrypoint."""
    if not isinstance(adapter, AnimaSeatAdapter):
        raise Rejected("Anima Matrix preparation requires the selected role adapter")
    scope, message, brand, input_path = adapter._qualify(role, selector)
    intent = build_case_matrix_intent(scope, account, message)
    reference = CaseMatrixIntent(intent["delivery_id"], digest(intent), intent["correlation_id"])
    selection_path, selection_pin = path(selection_file), pin(selection_sha256)
    selection = decode_json(_pinned_file(selection_path, selection_pin, 65_536))
    if (type(selection) is not dict or selection.get("transaction_id") != reference.delivery_id
            or selection.get("intent_sha256") != reference.intent_sha256):
        raise Rejected("Owner approval differs from the exact qualified Anima Matrix intent")
    result = await dispatch_reviewed("prepare", str(selection_path), selection_pin, client=client, clock=clock)
    if result != {
        "status": "prepared", "delivery_id": reference.delivery_id,
        "intent_sha256": reference.intent_sha256, "correlation_id": reference.correlation_id,
    }:
        raise Rejected("Frank retained an unexpected Anima Matrix intent")
    return PreparedAnimaSeat(role, reference, canonical(scope), brand, input_path)
