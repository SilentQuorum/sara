"""The executive summary is derived only from structured findings, never a
second model call — it must agree with the operator's own triage."""

import unittest

from sara.summary import exec_summary


def finding(title, severity, status="pending", confirmed_count=1, summary=""):
    return {"title": title, "severity": severity, "status": status,
           "confirmed_count": confirmed_count, "summary": summary}


class ExecSummary(unittest.TestCase):
    def test_empty_findings(self):
        text = exec_summary([], "example.com", "done")
        self.assertIn("No structured findings", text)

    def test_counts_and_top_items(self):
        findings = [finding("A", "critical"), finding("B", "high"),
                   finding("C", "low", status="resolved")]
        text = exec_summary(findings, "example.com", "done")
        self.assertIn("3 finding(s)", text)
        self.assertIn("1 critical", text)
        self.assertIn("1 already triaged as resolved", text)
        self.assertIn("**[critical]** A", text)
        self.assertNotIn("**[low]** C", text)   # resolved, not in "top open items"

    def test_confirmed_count_is_surfaced(self):
        text = exec_summary([finding("A", "high", confirmed_count=3)], "example.com", "done")
        self.assertIn("confirmed independently 3×", text)

    def test_all_closed_says_so(self):
        text = exec_summary([finding("A", "high", status="resolved")], "example.com", "done")
        self.assertIn("already been triaged as closed", text)


if __name__ == "__main__":
    unittest.main()
