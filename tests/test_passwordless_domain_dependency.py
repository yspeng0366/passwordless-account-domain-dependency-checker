import os
import sys
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "src")
)

from passwordless_domain_dependency import assess_dependency, summarize


def evidence(**overrides):
    base = {
        "checked_at": "2030-01-01T00:00:00+00:00",  # example
        "domain_expires_at": "2031-01-01T00:00:00+00:00",  # example
        "renewal_window_opens_at": "2030-07-01T00:00:00+00:00",  # example
        "passwordless_account_count": 7,  # example
        "has_password_fallback": False,
        "risk_horizon_days": 30,  # example
    }
    base.update(overrides)
    return base


class TestVerdicts(unittest.TestCase):
    def test_safe_beyond_horizon_window_closed(self):
        r = assess_dependency(evidence())
        self.assertEqual(r["verdict"], "safe")
        self.assertEqual(r["accounts_at_stake"], 0)

    def test_safe_when_no_accounts_depend(self):
        r = assess_dependency(
            evidence(
                passwordless_account_count=0,
                checked_at="2032-01-01T00:00:00+00:00",
            )
        )
        self.assertEqual(r["verdict"], "safe")

    def test_password_fallback_wins_even_after_expiry(self):
        r = assess_dependency(
            evidence(
                has_password_fallback=True,
                checked_at="2032-01-01T00:00:00+00:00",
            )
        )
        self.assertEqual(r["verdict"], "has_password_fallback")
        self.assertEqual(r["accounts_at_stake"], 0)

    def test_already_expired(self):
        r = assess_dependency(
            evidence(checked_at="2031-06-01T00:00:00+00:00")
        )
        self.assertEqual(r["verdict"], "already_expired_accounts_lost")
        self.assertEqual(r["accounts_at_stake"], 7)
        self.assertLess(r["seconds_until_expiry"], 0)

    def test_expiry_instant_itself_counts_expired(self):
        r = assess_dependency(
            evidence(checked_at="2031-01-01T00:00:00+00:00")
        )
        self.assertEqual(r["verdict"], "already_expired_accounts_lost")
        self.assertEqual(r["seconds_until_expiry"], 0)

    def test_expiry_within_horizon_is_risk(self):
        r = assess_dependency(
            evidence(checked_at="2030-12-15T00:00:00+00:00")
        )
        self.assertEqual(r["verdict"], "expiry_risk_accounts_at_stake")

    def test_horizon_edge_counts_as_risk(self):
        # Exactly 30 example days before expiry.
        r = assess_dependency(
            evidence(checked_at="2030-12-02T00:00:00+00:00")
        )
        self.assertEqual(r["verdict"], "expiry_risk_accounts_at_stake")

    def test_one_second_beyond_horizon_not_risk(self):
        r = assess_dependency(
            evidence(checked_at="2030-12-01T23:59:59+00:00")
        )
        self.assertEqual(r["verdict"], "renewal_window_open")

    def test_renewal_window_open(self):
        r = assess_dependency(
            evidence(checked_at="2030-08-01T00:00:00+00:00")
        )
        self.assertEqual(r["verdict"], "renewal_window_open")
        self.assertEqual(r["accounts_at_stake"], 7)

    def test_window_opening_instant_counts_open(self):
        r = assess_dependency(
            evidence(checked_at="2030-07-01T00:00:00+00:00")
        )
        self.assertEqual(r["verdict"], "renewal_window_open")

    def test_window_opens_after_expiry_is_risk(self):
        r = assess_dependency(
            evidence(renewal_window_opens_at="2031-02-01T00:00:00+00:00")
        )
        self.assertEqual(r["verdict"], "expiry_risk_accounts_at_stake")
        self.assertIn("renewal_window_opens_after_expiry", r["reasons"])

    def test_risk_beats_window_open(self):
        r = assess_dependency(
            evidence(checked_at="2030-12-20T00:00:00+00:00")
        )
        self.assertEqual(r["verdict"], "expiry_risk_accounts_at_stake")

    def test_z_suffix_and_offsets(self):
        r = assess_dependency(
            evidence(
                checked_at="2030-08-01T08:00:00+08:00",
                domain_expires_at="2031-01-01T00:00:00Z",
            )
        )
        self.assertEqual(r["verdict"], "renewal_window_open")


class TestInsufficientEvidence(unittest.TestCase):
    def assert_insufficient(self, ev):
        r = assess_dependency(ev)
        self.assertEqual(r["verdict"], "insufficient_evidence")
        self.assertIsNone(r["accounts_at_stake"])
        return r

    def test_missing_field(self):
        ev = evidence()
        del ev["domain_expires_at"]
        self.assert_insufficient(ev)

    def test_unknown_field_rejected_and_not_echoed(self):
        ev = evidence()
        ev["secret_note_xyz"] = "x"
        r = self.assert_insufficient(ev)
        self.assertNotIn("secret_note_xyz", str(r))

    def test_non_dict_inputs(self):
        for bad in (None, [], "safe", 42, True):
            self.assert_insufficient(bad)

    def test_bool_is_not_int_count(self):
        self.assert_insufficient(evidence(passwordless_account_count=True))

    def test_one_is_not_bool_fallback(self):
        self.assert_insufficient(evidence(has_password_fallback=1))

    def test_zero_is_not_bool_fallback(self):
        self.assert_insufficient(evidence(has_password_fallback=0))

    def test_bool_is_not_int_horizon(self):
        self.assert_insufficient(evidence(risk_horizon_days=False))

    def test_negative_and_absurd_counts(self):
        self.assert_insufficient(evidence(passwordless_account_count=-1))
        self.assert_insufficient(
            evidence(passwordless_account_count=10**30)
        )

    def test_negative_horizon(self):
        self.assert_insufficient(evidence(risk_horizon_days=-5))

    def test_naive_timestamps_rejected(self):
        self.assert_insufficient(
            evidence(checked_at="2030-01-01T00:00:00")
        )
        self.assert_insufficient(
            evidence(domain_expires_at="2031-01-01T00:00:00")
        )

    def test_date_only_and_garbage_timestamps(self):
        self.assert_insufficient(evidence(checked_at="2030-01-01"))
        self.assert_insufficient(evidence(checked_at="not-a-time"))
        self.assert_insufficient(evidence(checked_at=1893456000))

    def test_float_count_rejected(self):
        self.assert_insufficient(evidence(passwordless_account_count=7.0))

    def test_missing_evidence_never_safe(self):
        self.assertNotEqual(assess_dependency({})["verdict"], "safe")


class TestSummarize(unittest.TestCase):
    def test_counts_and_blocking(self):
        results = [
            assess_dependency(evidence()),
            assess_dependency(
                evidence(checked_at="2030-08-01T00:00:00+00:00")
            ),
            assess_dependency({}),
        ]
        s = summarize(results)
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["counts"]["safe"], 1)
        self.assertEqual(s["counts"]["renewal_window_open"], 1)
        self.assertEqual(s["counts"]["insufficient_evidence"], 1)
        self.assertEqual(s["blocking"], 2)

    def test_malformed_entries_count_insufficient(self):
        s = summarize([None, "safe", {"verdict": "bogus"}, {"x": 1}])
        self.assertEqual(s["counts"]["insufficient_evidence"], 4)
        self.assertEqual(s["blocking"], 4)

    def test_non_list_input_never_all_safe(self):
        for bad in (None, "safe", {"verdict": "safe"}, 0):
            s = summarize(bad)
            self.assertEqual(s["blocking"], 1)
            self.assertEqual(s["counts"]["safe"], 0)

    def test_empty_list(self):
        s = summarize([])
        self.assertEqual(s["total"], 0)
        self.assertEqual(s["blocking"], 0)


if __name__ == "__main__":
    unittest.main()
