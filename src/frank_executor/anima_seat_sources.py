"""The retained Anima Narrative and QA role and skill sources."""
from dataclasses import dataclass
from hashlib import sha256
from types import MappingProxyType

from .anima_inputs import ORIGINAL_SOP_SHA256
from .model import Rejected


SOURCE_REVISION = "f40d641ccecdce2fb23ea9d68556f21feb284b9a"
NARRATIVE = "narrative-development"
QA = "qa"
SOP_PATH = ".claude/skills/brand-package/SKILL.md"


@dataclass(frozen=True)
class SeatSource:
    number: int
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    files: tuple[tuple[str, str], ...]


def _skill(name, digest):
    return f".claude/skills/{name}/SKILL.md", digest


_SEATS = MappingProxyType({
    NARRATIVE: SeatSource(4, ("strategy_handoff",), ("narrative_handoff", "writing_summary"), (
        (SOP_PATH, ORIGINAL_SOP_SHA256),
        ("agents/brand-strategy/agent.md", "f777092f84f82685883cdae3f5fd3e9626a9ec5abb22d2299bc6cf59882956b6"),
        ("agents/narrative-development/agent.md", "65d074498117c6c6850930fdb530ab87dab7d9288dae89ddfafb678397f8d53b"),
        _skill("ogilvy-copy-principles", "7911e822875ef1d3a335b9c50ad49531b8a59129c04109a28e51231dab9a8c8f"),
        _skill("lindstrom-emotional-layering", "99673356cb65645a664ccb8969cff51a59ba6678eb7fca4068196785bad30684"),
        _skill("narrative-drafting", "ceb116dd93800b5bf9c7f104d9332652b2e5451cd401bcf383fe9e2fed0142c3"),
        _skill("platform-style-guide", "79f458ccc58054b8a7529baf50c335cd23540c858e99f463635cf5f01d6d8c2b"),
    )),
    QA: SeatSource(8, ("creative_director_handoff", "brand_package", "knowledge_snapshot"),
                   ("updated_package", "qa_report"), (
        (SOP_PATH, ORIGINAL_SOP_SHA256),
        ("agents/creative-director/agent.md", "4e7d89d086ef0bc8f1006761e1ec6f0f30405600e418b5abaf86db14db013b35"),
        ("agents/qa/agent.md", "b0cb071e95cfd2381e2e76ff5a1cfdf22576028b67931e2ba5daf77fc0462f80"),
        _skill("consolidate-brand-package", "678d32b967f8deaa6d3c53252c1fc4ca6cdbce2fc7d20d2912b1cab8776206bc"),
        _skill("qmd-query", "fecd04bb8f508b67739552baaed93480ee8a296cf42ce3a272f1d8f98f6f3224"),
        _skill("brand-alignment", "c5f2aa6a1eaffc18c0139043d31f5734ec32e1a4ebc208af5e6aa45f0f273aff"),
        _skill("cross-artifact-consistency", "ed8c17fa230f6167547b14588a8d7bcd94cbc056adddfc9eb86a6056b474767e"),
        _skill("accessibility-scan", "34dc2b1523e544962bcc00e45bab2fa1666ca84bff08064f9ed698c03be06ded"),
    )),
})


def seat_source(role):
    if type(role) is not str or role not in _SEATS:
        raise Rejected("Anima role has no selected Narrative or QA source")
    return _SEATS[role]


def seat_source_binding(role):
    return {"revision": SOURCE_REVISION, "files": dict(seat_source(role).files)}


class AnimaSeatSources:
    """Verify retained bytes supplied by the selected Procedure source reader."""

    def __init__(self, *, revision, read_file):
        if revision != SOURCE_REVISION or not callable(read_file):
            raise Rejected("Exact retained Anima role source revision required")
        self._read_file = read_file

    def verify(self, role):
        for path, expected in seat_source(role).files:
            try:
                raw = self._read_file(path)
            except (KeyError, OSError) as error:
                raise Rejected("A retained Anima role or skill source is unavailable") from error
            if type(raw) is not bytes or sha256(raw).hexdigest() != expected:
                raise Rejected("A retained Anima role or skill source differs from its pin")
        return seat_source_binding(role)
