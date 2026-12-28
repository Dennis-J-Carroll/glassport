"""Pure policy decisions over trusted detector output; no transport operations.

Callers may inspect a decision without enforcing it. Both HTTP and stdio gates
share the rule definitions and canonical block reasons in this module; a
transport still owns session routing, delivery semantics, and persisted
decision evidence.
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


REASON_NO_FINDINGS = "no_actionable_findings"
REASON_OBSERVED = "observed_findings"
REASON_OUTSIDE_SURFACE = "outside_observed_surface"
REASON_SENSITIVE_INPUT_RESPONSE = "sensitive_input_response"
REASON_TAINT = "taint_detected"
REASON_SCHEMA = "schema_violation"
REASON_PII_EXFILTRATION = "pii_exfiltration"

# Subcategories produced by SemanticTaintDetector (`detectors._TAINT_PATTERNS`).
TAINT_SUBCATEGORIES = frozenset({
    "role_switch_delimiter",
    "zero_width_obfuscation",
})

# Positive-presence rules rest on bytes observed directly inside the request
# frame itself rather than exclusion against a declared tool catalog.
POSITIVE_PRESENCE_REASONS = frozenset({
    REASON_SENSITIVE_INPUT_RESPONSE,
    REASON_TAINT,
    REASON_PII_EXFILTRATION,
})


@dataclass(frozen=True)
class PolicyRules:
    """Shared declarative enforcement ruleset across transports.

    Defaults to pure observation (all False). ``HTTP_GATE_DEFAULT_RULES``
    arms proved out-of-surface blocking; ``STDIO_GATE_RULES`` additionally
    arms semantic taint, declared-schema, and credential-exfiltration blocks.
    """

    block_fabricated: bool = False
    block_sensitive_input_responses: bool = False
    block_taint: bool = False
    block_schema_violation: bool = False
    block_pii_exfiltration: bool = False

    def __post_init__(self) -> None:
        for field_name in ("block_fabricated", "block_sensitive_input_responses",
                           "block_taint", "block_schema_violation",
                           "block_pii_exfiltration"):
            if type(getattr(self, field_name)) is not bool:
                raise ValueError(f"{field_name} must be a boolean")

    def has_parity_rules(self) -> bool:
        """True when any opt-in parity rule beyond fabricated/inputResponses is armed."""
        return (self.block_taint
                or self.block_schema_violation
                or self.block_pii_exfiltration)

    def with_candidate_fabricated(self) -> PolicyRules:
        """Return a copy with ``block_fabricated=True`` for candidate recording."""
        if self.block_fabricated:
            return self
        return PolicyRules(
            block_fabricated=True,
            block_sensitive_input_responses=self.block_sensitive_input_responses,
            block_taint=self.block_taint,
            block_schema_violation=self.block_schema_violation,
            block_pii_exfiltration=self.block_pii_exfiltration,
        )

    def to_profile_dict(self) -> dict[str, bool]:
        """Compact, deterministic representation for persisted journal profiles."""
        return {
            "block_taint": self.block_taint,
            "block_schema_violation": self.block_schema_violation,
            "block_pii_exfiltration": self.block_pii_exfiltration,
        }


HTTP_GATE_DEFAULT_RULES = PolicyRules(block_fabricated=True)
STDIO_GATE_RULES = PolicyRules(
    block_fabricated=True,
    block_taint=True,
    block_schema_violation=True,
    block_pii_exfiltration=True,
)


@dataclass(frozen=True)
class Decision:
    action: Action
    event_id: str
    annotation_ids: tuple[str, ...]
    reason: str


def _is_outbound_pii_credential(ann: Annotation) -> bool:
    """True for severity-3 outbound tool-call PII/credential findings."""
    sub = getattr(ann, "subcategory", "")
    return (ann.severity == 3
            and ann.kind == AnnotationKind.DIVERGENCE
            and isinstance(sub, str)
            and sub.startswith("pii_")
            and not sub.startswith("pii_in_result_"))


def _select_action(findings: tuple[Annotation, ...],
                   rules: PolicyRules) -> tuple[Action, str]:
    """Warn for severity 1+ and optionally block per the active PolicyRules.

    Findings already belong to the current event and exclude informational
    records. Fabricated-call blocking requires severity 3, hallucination kind,
    subcategory ``fabricated_tool_call``, and ``no_declaration_seen is False``.
    Sensitive inputResponses blocking requires severity 3, divergence kind,
    and subcategory ``input_response_sensitive``. Opt-in parity rules enforce
    severity-3 semantic taint, declared-schema violations (severity 2+), and
    severity-3 outbound credential exfiltration.
    """
    if rules.block_fabricated and any(
        a.severity == 3 and a.kind == AnnotationKind.HALLUCINATION
        and a.subcategory == "fabricated_tool_call"
        and a.metadata.get("no_declaration_seen") is False
        for a in findings
    ):
        return Action.BLOCK, REASON_OUTSIDE_SURFACE
    if rules.block_sensitive_input_responses and any(
        a.severity == 3 and a.kind == AnnotationKind.DIVERGENCE
        and a.subcategory == "input_response_sensitive"
        for a in findings
    ):
        return Action.BLOCK, REASON_SENSITIVE_INPUT_RESPONSE
    if rules.block_taint and any(
        a.severity == 3 and a.kind == AnnotationKind.HALLUCINATION
        and a.subcategory in TAINT_SUBCATEGORIES
        for a in findings
    ):
        return Action.BLOCK, REASON_TAINT
    if rules.block_schema_violation and any(
        a.severity >= 2 and a.kind == AnnotationKind.DIVERGENCE
        and a.subcategory == "schema_violation"
        for a in findings
    ):
        return Action.BLOCK, REASON_SCHEMA
    if rules.block_pii_exfiltration and any(
        _is_outbound_pii_credential(a) for a in findings
    ):
        return Action.BLOCK, REASON_PII_EXFILTRATION
    if findings:
        return Action.WARN, REASON_OBSERVED
    return Action.ALLOW, REASON_NO_FINDINGS


def decide(event_id: str, annotations: Iterable[Annotation], *,
           block_fabricated: bool = False,
           block_sensitive_input_responses: bool = False,
           block_taint: bool = False,
           block_schema_violation: bool = False,
           block_pii_exfiltration: bool = False,
           rules: PolicyRules | None = None) -> Decision:
    """Select an action for one event; observation is the default.

    Only positive-severity, non-INFO findings linked to this event participate.
    Pass engine-produced annotations, never peer-supplied purported findings.
    By default no blocking rule is armed; callers opt in via ``block_*`` flags
    or a :class:`PolicyRules` instance. No traffic is changed here.
    """
    if not isinstance(event_id, str) or not event_id:
        raise ValueError("policy requires a nonempty event id")
    if rules is not None:
        if not isinstance(rules, PolicyRules):
            raise ValueError("rules must be a PolicyRules instance")
        effective = rules
    else:
        effective = PolicyRules(
            block_fabricated=block_fabricated,
            block_sensitive_input_responses=block_sensitive_input_responses,
            block_taint=block_taint,
            block_schema_violation=block_schema_violation,
            block_pii_exfiltration=block_pii_exfiltration,
        )
    findings = tuple(a for a in annotations if a.event_id == event_id
                     and a.kind != AnnotationKind.INFO and a.severity > 0)
    action, reason = _select_action(findings, effective)
    return Decision(action, event_id, tuple(sorted({a.id for a in findings})), reason)
