"""False-positive tuning — learn from analyst feedback to cut alert noise.

The loop the original project never had: when an analyst marks an alert as
``false_positive``, Argus treats that ``(rule, source IP)`` pair as *suppressed*
— the engine stops raising new alerts for it (see
:func:`app.detection.engine._persist_findings`). :func:`tuning_report` then
surfaces each rule's false-positive rate and how many source IPs it has
suppressed, so noisy rules are easy to spot and retune.
"""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.enums import AlertStatus
from app.models.rule import DetectionRule
from app.schemas.detection import RuleTuning


def suppressed_pairs(db: Session) -> set[tuple[int, str]]:
    """``(rule_id, source_ip)`` pairs an analyst has marked false-positive."""
    rows = db.execute(
        select(Alert.rule_id, Alert.source_ip).where(
            Alert.status == AlertStatus.false_positive,
            Alert.rule_id.is_not(None),
            Alert.source_ip.is_not(None),
        )
    ).all()
    # The SQL already drops NULLs; the check narrows the Optional column types.
    return {(rule_id, ip) for rule_id, ip in rows if rule_id is not None and ip is not None}


def _counts_by_rule(db: Session, *, only_false_positive: bool = False) -> dict[int, int]:
    stmt = select(Alert.rule_id, func.count()).where(Alert.rule_id.is_not(None))
    if only_false_positive:
        stmt = stmt.where(Alert.status == AlertStatus.false_positive)
    stmt = stmt.group_by(Alert.rule_id)
    return {rule_id: count for rule_id, count in db.execute(stmt).all() if rule_id is not None}


def _suggest(alerts: int, rate: float, suppressed: int) -> str:
    if alerts == 0:
        return "No alerts yet."
    if rate >= 0.5 and alerts >= 3:
        return "High false-positive rate — raise the threshold or allowlist noisy sources."
    if suppressed:
        return f"{suppressed} source IP(s) suppressed from analyst feedback."
    return "Healthy — no tuning needed."


def tuning_report(db: Session) -> list[RuleTuning]:
    """Per-rule false-positive stats, noisiest first."""
    total = _counts_by_rule(db)
    false_positives = _counts_by_rule(db, only_false_positive=True)

    suppressed: dict[int, int] = {}
    for rule_id, _ip in suppressed_pairs(db):
        suppressed[rule_id] = suppressed.get(rule_id, 0) + 1

    report: list[RuleTuning] = []
    for rule in db.scalars(select(DetectionRule)):
        alerts = total.get(rule.id, 0)
        fp = false_positives.get(rule.id, 0)
        rate = round(fp / alerts, 2) if alerts else 0.0
        supp = suppressed.get(rule.id, 0)
        report.append(
            RuleTuning(
                rule_key=rule.key,
                name=rule.name,
                alerts=alerts,
                false_positives=fp,
                false_positive_rate=rate,
                suppressed_ips=supp,
                suggestion=_suggest(alerts, rate, supp),
            )
        )
    report.sort(key=lambda r: (-r.false_positive_rate, -r.alerts))
    return report
