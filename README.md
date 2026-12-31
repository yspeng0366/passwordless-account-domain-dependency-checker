# passwordless-account-domain-dependency-checker

Offline, pure-function audit of **recorded** evidence about accounts that
have **no password**: the only way in is a verification code sent to an
email address on a single domain. If that domain expires, the whole
batch of accounts is lost at once. This checker answers: *given what we
recorded, are those accounts safe, is the renewal window open, are they
at risk, or are they already lost?*

> This project does **not** query DNS, a registrar, or a mailbox, and it
> never logs in anywhere. It judges evidence a caller already recorded,
> so a risky dependency is caught in review or CI before expiry day.

## Why

A domain-expiry reminder tells you a domain is expiring. It does not
tell you what dies with it. When a batch of passwordless accounts hangs
off one domain's mailboxes, "the domain expired" and "every account is
unrecoverable" are the same event -- and by the time anyone notices,
there is no password reset path left, because the reset mail goes to
the dead domain too.

## Verdicts

| Verdict | Meaning |
|---|---|
| `safe` | Complete evidence; no passwordless accounts depend on the domain, or expiry is beyond the risk horizon and the renewal window is not yet open. |
| `renewal_window_open` | Window open, expiry still beyond the horizon. Renew now, calmly. |
| `expiry_risk_accounts_at_stake` | Expiry inside the risk horizon, or the renewal window only opens after expiry. Accounts are on the line. |
| `already_expired_accounts_lost` | Expiry instant reached with dependent accounts. |
| `has_password_fallback` | A password fallback exists; the domain is not a single point of failure. |
| `insufficient_evidence` | Missing, malformed, or unknown-field evidence. Never a pass. |

All numbers in examples are illustrative; see `config.example.yaml`.

## Iron rules

- Missing or malformed evidence is **never** `safe`.
- Unknown fields reject the whole record, and unknown field names are
  never echoed back in reasons or errors.
- `bool` is not an `int`, and `1` is not a `bool`.
- Naive timestamps (no UTC offset) are rejected.
- Boundaries: the expiry instant counts as expired; the window-opening
  instant counts as open; expiry exactly at the horizon edge is at risk.

## How this differs from sibling checkers

| Project | Question it answers | What it does not judge |
|---|---|---|
| `domain-renewal-window-checker` | Is this one domain inside its renewal window yet? | Which accounts die if it lapses; password fallback; batch loss. |
| `trial-conversion-trap-checker` | Will a free trial silently convert to paid, and when must you cancel? | Domain expiry; account dependency on mail delivery. |
| this project | Are passwordless accounts that depend on one domain safe, actionable, at risk, or already lost? | Renewal mechanics of the domain itself; trial billing. |

## Usage (shell)

```python
from passwordless_domain_dependency import assess_dependency

result = assess_dependency({
    "checked_at": "2030-08-01T00:00:00+00:00",            # example
    "domain_expires_at": "2031-01-01T00:00:00+00:00",     # example
    "renewal_window_opens_at": "2030-07-01T00:00:00+00:00",  # example
    "passwordless_account_count": 7,                      # example
    "has_password_fallback": False,                       # example
    "risk_horizon_days": 30,                              # example
})
# -> verdict renewal_window_open, accounts_at_stake 7 (example values)
```

Run tests: `python3 -m unittest discover -s tests -v`

## Scope

Shell project: interface, evidence shape, verdict policy, and tests.
No registrar, DNS, mailbox, or login integration is included, and no
real account, domain, or credential data belongs in this repository.
