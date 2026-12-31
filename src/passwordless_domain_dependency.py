"""Offline audit of passwordless accounts that depend on one email domain.

Some accounts have no password at all: the only way in is a verification
code sent to an email address on a single domain. If that domain expires,
the whole batch of accounts is lost at once -- there is no password to
fall back on. This module judges *recorded evidence* about that
dependency. It never touches the network, DNS, a registrar, or a mailbox.

Verdicts, in priority order:

- ``insufficient_evidence``: evidence missing, malformed, or carrying
  unknown fields. Never a pass, and unknown field names are never echoed.
- ``has_password_fallback``: a password (or equivalent) fallback exists,
  so the domain is not the single point of failure.
- ``already_expired_accounts_lost``: the domain expiry instant has been
  reached and passwordless accounts depend on it.
- ``expiry_risk_accounts_at_stake``: expiry is within the risk horizon,
  or the renewal window only opens after expiry (renewal impossible in
  time), with accounts at stake.
- ``renewal_window_open``: the renewal window is open and expiry is
  still beyond the risk horizon. Act now, calmly.
- ``safe``: complete evidence, and either no passwordless accounts depend
  on the domain, or expiry is beyond the horizon with the window not yet
  open. Missing evidence can never produce ``safe``.

Iron rules:

- ``bool`` is not an ``int`` and ``1`` is not a ``bool`` (exact types).
- Naive timestamps (no UTC offset) are rejected.
- Equality boundaries: the expiry instant itself counts as expired; the
  renewal-window opening instant counts as open; expiry exactly at the
  risk-horizon edge counts as at risk.
"""

from datetime import datetime, timedelta

VERDICTS = (
    "safe",
    "renewal_window_open",
    "expiry_risk_accounts_at_stake",
    "already_expired_accounts_lost",
    "has_password_fallback",
    "insufficient_evidence",
)

# Verdicts that must block a "nothing to do" conclusion.
BLOCKING = frozenset(
    {
        "renewal_window_open",
        "expiry_risk_accounts_at_stake",
        "already_expired_accounts_lost",
        "insufficient_evidence",
    }
)

_FIELDS = frozenset(
    {
        "checked_at",
        "domain_expires_at",
        "renewal_window_opens_at",
        "passwordless_account_count",
        "has_password_fallback",
        "risk_horizon_days",
    }
)

_MAX_ACCOUNT_COUNT = 10_000_000  # example cap: absurd counts are malformed
_MAX_RISK_HORIZON_DAYS = 3650  # example cap: ~10 years


def _parse_timestamp(value):
    """Return an aware datetime, or None for anything malformed/naive."""
    if type(value) is not str:
        return None
    text = value.strip()
    if "T" not in text:
        return None
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def _insufficient():
    return {
        "verdict": "insufficient_evidence",
        "reasons": ["evidence_missing_or_malformed"],
        "accounts_at_stake": None,
        "seconds_until_expiry": None,
    }


def assess_dependency(evidence):
    """Judge one recorded dependency snapshot. Pure function, no I/O."""
    if type(evidence) is not dict:
        return _insufficient()
    keys = set(evidence.keys())
    if keys != _FIELDS:
        # Missing or unknown fields: reject the whole record, echo nothing.
        return _insufficient()

    checked_at = _parse_timestamp(evidence["checked_at"])
    expires_at = _parse_timestamp(evidence["domain_expires_at"])
    window_opens_at = _parse_timestamp(evidence["renewal_window_opens_at"])
    if checked_at is None or expires_at is None or window_opens_at is None:
        return _insufficient()

    count = evidence["passwordless_account_count"]
    if type(count) is not int or not 0 <= count <= _MAX_ACCOUNT_COUNT:
        return _insufficient()

    fallback = evidence["has_password_fallback"]
    if type(fallback) is not bool:
        return _insufficient()

    horizon_days = evidence["risk_horizon_days"]
    if type(horizon_days) is not int or not 0 <= horizon_days <= _MAX_RISK_HORIZON_DAYS:
        return _insufficient()

    seconds_until_expiry = int((expires_at - checked_at).total_seconds())

    def result(verdict, reasons, at_stake):
        return {
            "verdict": verdict,
            "reasons": reasons,
            "accounts_at_stake": at_stake,
            "seconds_until_expiry": seconds_until_expiry,
        }

    if fallback:
        return result("has_password_fallback", ["password_fallback_present"], 0)
    if count == 0:
        return result("safe", ["no_passwordless_accounts_depend_on_domain"], 0)
    if checked_at >= expires_at:
        return result(
            "already_expired_accounts_lost",
            ["domain_expiry_reached_with_accounts_dependent"],
            count,
        )
    if window_opens_at > expires_at:
        return result(
            "expiry_risk_accounts_at_stake",
            ["renewal_window_opens_after_expiry"],
            count,
        )
    if expires_at - checked_at <= timedelta(days=horizon_days):
        return result(
            "expiry_risk_accounts_at_stake",
            ["expiry_within_risk_horizon"],
            count,
        )
    if checked_at >= window_opens_at:
        return result(
            "renewal_window_open",
            ["renewal_window_open_before_expiry"],
            count,
        )
    return result("safe", ["expiry_beyond_risk_horizon_window_not_open"], 0)


def summarize(results):
    """Count verdicts over assess_dependency outputs; never crashes.

    Anything that is not a well-formed result dict counts as
    ``insufficient_evidence`` -- a malformed summary input must never
    read as "all safe".
    """
    counts = {verdict: 0 for verdict in VERDICTS}
    if type(results) is not list:
        counts["insufficient_evidence"] = 1
        return {"total": 0, "counts": counts, "blocking": 1}
    for entry in results:
        verdict = entry.get("verdict") if type(entry) is dict else None
        if type(verdict) is str and verdict in counts:
            counts[verdict] += 1
        else:
            counts["insufficient_evidence"] += 1
    blocking = sum(counts[verdict] for verdict in BLOCKING)
    return {"total": len(results), "counts": counts, "blocking": blocking}
