"""Pure policy decisions over trusted detector output; no transport operations.

Callers may inspect a decision without enforcing it. Neither the passive tap
nor the existing stdio gate invokes this module. An HTTP enforcer must still
provide session routing, delivery semantics, and persisted decision evidence.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

from glassport.interaction_trace import Annotation, AnnotationKind


class Action(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"


@dataclass(frozen=True)
class Decision:
    action: Action
    event_id: str
    annotation_ids: tuple[str, ...]
    reason: str


def _select_action(findings: tuple[Annotation, ...], block_fabricated: bool,
                   block_sensitive_input_responses: bool = False) -> tuple[Action, str]:
    """Warn for severity 1+ and optionally block selected severity-3 findings.

    Findings already belong to the current event and exclude informational
    records. Fabricated-call blocking requires severity 3, hallucination kind,
    subcategory fabricated_tool_call, and metadata no_declaration_seen
    explicitly False. Sensitive inputResponses blocking requires severity 3,
    divergence kind, and subcategory input_response_sensitive.
    """
    if block_fabricated and any(
        a.severity == 3 and a.kind == AnnotationKind.HALLUCINATION
        and a.subcategory == "fabricated_tool_call"
        and a.metadata.get("no_declaration_seen") is False
        for a in findings
    ):
        return Action.BLOCK, "outside_observed_surface"
    if block_sensitive_input_responses and any(
        a.severity == 3 and a.kind == AnnotationKind.DIVERGENCE
        and a.subcategory == "input_response_sensitive"
        for a in findings
    ):
        return Action.BLOCK, "sensitive_input_response"
    if findings:
        return Action.WARN, "observed_findings"
    return Action.ALLOW, "no_actionable_findings"


def decide(event_id: str, annotations: Iterable[Annotation], *,
           block_fabricated: bool = False,
           block_sensitive_input_responses: bool = False) -> Decision:
    """Select an action for one event; observation is the default.

    Only positive-severity, non-INFO findings linked to this event participate.
    Pass engine-produced annotations, never peer-supplied purported findings.
    Optional blocking rules apply only to their explicitly enabled categories,
    never to all severity-3 findings. No traffic is changed here.
    """
    if not isinstance(event_id, str) or not event_id:
        raise ValueError("policy requires a nonempty event id")
    if type(block_fabricated) is not bool:
        raise ValueError("block_fabricated must be a boolean")
    if type(block_sensitive_input_responses) is not bool:
        raise ValueError("block_sensitive_input_responses must be a boolean")
    findings = tuple(a for a in annotations if a.event_id == event_id
                     and a.kind != AnnotationKind.INFO and a.severity > 0)
    action, reason = _select_action(
        findings, block_fabricated, block_sensitive_input_responses)
    return Decision(action, event_id, tuple(sorted({a.id for a in findings})), reason)
