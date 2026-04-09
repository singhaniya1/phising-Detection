import unittest

import app


class AnalyzeUrlTests(unittest.TestCase):
    def test_high_risk_url_scores_aggressively(self) -> None:
        result = app.analyze_url("http://192.168.0.8/paypal-login/verify?password=1&redirect=http://evil.test")

        self.assertEqual(result["mode"], "url")
        self.assertEqual(result["risk"], "High")
        self.assertGreaterEqual(result["score"], 70)
        self.assertTrue(result["normalizedTarget"].startswith("http://"))

    def test_plain_domain_is_normalized(self) -> None:
        result = app.analyze_url("example.com")

        self.assertEqual(result["normalizedTarget"], "http://example.com")
        self.assertIn(result["risk"], {"Low", "Medium"})


class AnalyzeMessageTests(unittest.TestCase):
    def test_message_with_pressure_and_link_is_high_risk(self) -> None:
        result = app.analyze_message(
            "Dear customer, act now! Your bank account will be suspended immediately. "
            "Verify your password at secure-wallet-login.example/reset!!!"
        )

        self.assertEqual(result["mode"], "message")
        self.assertEqual(result["risk"], "High")
        self.assertGreaterEqual(result["urlCount"], 1)
        self.assertTrue(result["advice"])

    def test_benign_message_stays_low(self) -> None:
        result = app.analyze_message("Team lunch moved to 1 PM. Menu is posted on the intranet.")

        self.assertIn(result["risk"], {"Minimal", "Low"})
        self.assertLess(result["score"], 40)


if __name__ == "__main__":
    unittest.main()
