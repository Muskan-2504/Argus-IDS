"""Enrichment orchestration: look up an IP's geo, reputation and Tor status,
cached in the ``ip_enrichment`` table.

A cached row is served until it is ``ENRICHMENT_TTL_DAYS`` old, then looked
up again (reputation in particular goes stale). A refresh only overwrites what
a provider actually answered, so a provider outage doesn't wipe good data.
Tor membership comes from an in-memory list, so it is re-checked on every
lookup at no cost and follows the list's daily refresh.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.core.config import settings
from app.enrich.geoip import lookup_geo
from app.enrich.reputation import lookup_reputation
from app.enrich.tor import lookup_tor
from app.models.enrichment import IpEnrichment


def enrichment_enabled() -> bool:
    """True when at least one provider is configured."""
    return bool(
        settings.geoip_db_path
        or settings.geoip_use_ipapi
        or settings.abuseipdb_api_key
        or settings.tor_exit_list
    )


def _is_stale(record: IpEnrichment, now: datetime) -> bool:
    updated = record.updated_at
    if updated is None:
        return True
    if updated.tzinfo is None:  # SQLite hands back naive datetimes
        updated = updated.replace(tzinfo=UTC)
    return now - updated >= timedelta(days=settings.enrichment_ttl_days)


def _lookup_into(record: IpEnrichment, ip: str, now: datetime) -> None:
    if (geo := lookup_geo(ip)) is not None:
        record.country, record.city = geo.country, geo.city
        record.latitude, record.longitude = geo.latitude, geo.longitude
    if (reputation := lookup_reputation(ip)) is not None:
        record.abuse_score = reputation.abuse_score
    # Set explicitly: onupdate doesn't fire when every value came back the same.
    record.updated_at = now


def enrich_ip(db: Session, ip: str, *, now: datetime | None = None) -> IpEnrichment | None:
    """Return enrichment for ``ip``: from cache while fresh, otherwise looked up
    via the providers. Returns ``None`` when enrichment is disabled."""
    if not enrichment_enabled():
        return None
    now = now or datetime.now(UTC)
    record = db.get(IpEnrichment, ip)
    changed = False
    if record is None:
        record = IpEnrichment(ip=ip)
        db.add(record)
        _lookup_into(record, ip, now)
        changed = True
    elif _is_stale(record, now):
        _lookup_into(record, ip, now)
        changed = True

    is_tor = lookup_tor(ip)
    if is_tor is not None and record.is_tor != is_tor:
        record.is_tor = is_tor
        changed = True

    if changed:
        db.commit()
        db.refresh(record)
    return record


def enrich_ips(db: Session, ips: Iterable[str | None]) -> None:
    """Enrich each distinct, non-null IP (no-op when enrichment is disabled)."""
    if not enrichment_enabled():
        return
    now = datetime.now(UTC)
    for ip in {i for i in ips if i}:
        enrich_ip(db, ip, now=now)
