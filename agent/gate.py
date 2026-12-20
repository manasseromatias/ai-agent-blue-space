"""The gate. Not decided by the prompt: checked in code before anything is published.

Fails closed: if an input is missing or malformed, nothing is published."""

MIN_HIGH_FACTS = 2
MIN_TOOLS = 2
MIN_TRUSTWORTHINESS = 6
MAX_HALLUCINATION_RISK = 5
CHECKS = ("g_high_facts", "g_tools", "g_trust", "g_risk")


def gate(tools, facts, trustworthiness, risk):
    """Returns (published, checks). trustworthiness and risk are 0-10; a higher risk is worse."""
    try:
        high = [f for f in facts if f.source in tools and f.level == "HIGH"]
        checks = {
            "g_high_facts": len(high) >= MIN_HIGH_FACTS,
            "g_tools": len({f.source for f in high}) >= MIN_TOOLS,
            "g_trust": trustworthiness >= MIN_TRUSTWORTHINESS,
            "g_risk": risk <= MAX_HALLUCINATION_RISK,
        }
    except (TypeError, AttributeError):
        return False, {name: False for name in CHECKS}
    return all(checks.values()), checks
