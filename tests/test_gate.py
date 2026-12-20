"""The gate and the confidence rules, one rule at a time. Run: python3 -m unittest"""
import unittest

from agent import confidence
from agent.facts import Fact
from agent.gate import CHECKS, gate


def fact(source, level="HIGH", **kw):
    return Fact("k", {}, source, level=level, **kw)


GOOD = dict(tools={"workspace", "idp"}, facts=[fact("workspace"), fact("idp")],
            trustworthiness=8, risk=2)


def run(**override):
    return gate(**dict(GOOD, **override))


class Gate(unittest.TestCase):
    def test_publishes_when_every_check_passes(self):
        ok, checks = run()
        self.assertTrue(ok)
        self.assertTrue(all(checks.values()))

    def test_one_tool_blocks(self):
        ok, checks = run(tools={"siem"}, facts=[fact("siem"), fact("siem")])
        self.assertFalse(ok)
        self.assertFalse(checks["g_tools"])

    def test_low_trustworthiness_blocks(self):
        ok, checks = run(trustworthiness=5)
        self.assertFalse(ok)
        self.assertFalse(checks["g_trust"])

    def test_high_risk_blocks(self):
        ok, checks = run(risk=6)
        self.assertFalse(ok)
        self.assertFalse(checks["g_risk"])

    def test_non_high_facts_do_not_count(self):
        ok, checks = run(facts=[fact("workspace"), fact("idp", level="LOW")])
        self.assertFalse(ok)
        self.assertFalse(checks["g_high_facts"])

    def test_facts_from_sources_outside_tools_do_not_count(self):
        ok, _ = run(tools={"workspace"})
        self.assertFalse(ok)

    def test_thresholds_are_inclusive(self):
        ok, _ = run(trustworthiness=6, risk=5)
        self.assertTrue(ok)

    def test_malformed_input_fails_closed(self):
        for bad in (dict(trustworthiness=None), dict(risk=None), dict(trustworthiness="8"),
                    dict(facts=[object()]), dict(facts=None), dict(tools=None)):
            with self.subTest(bad=bad):
                ok, checks = run(**bad)
                self.assertFalse(ok)
                self.assertEqual(set(checks), set(CHECKS))
                self.assertFalse(any(checks.values()))


class Confidence(unittest.TestCase):
    def test_single_tool_is_capped(self):
        value, *_ = confidence.hypothesis("h", [fact("siem", supports="h")])
        self.assertEqual(value, 0.6)

    def test_two_tools_reach_0_85(self):
        value, *_ = confidence.hypothesis("h", [fact("siem", supports="h"), fact("edr", supports="h")])
        self.assertEqual(value, 0.85)

    def test_contradiction_discounts(self):
        value, *_ = confidence.hypothesis("h", [fact("siem", supports="h"), fact("edr", contradicts="h")])
        self.assertEqual(value, 0.1)

    def test_only_corroboration_is_not_direct_support(self):
        value, *_ = confidence.hypothesis("h", [fact("idp", supports="h", corroborates=True)])
        self.assertEqual(value, 0.3)

    def test_corroboration_counts_as_second_tool_once_a_direct_fact_exists(self):
        # Documented limitation (see README): scenario 1's 0.85 is one direct fact + one corroborating.
        value, _, tools, _ = confidence.hypothesis(
            "h", [fact("workspace", supports="h"), fact("idp", supports="h", corroborates=True)])
        self.assertEqual(value, 0.85)
        self.assertEqual(tools, {"workspace", "idp"})


if __name__ == "__main__":
    unittest.main()
