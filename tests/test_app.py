import io
import unittest

from fastapi.testclient import TestClient

from backend.app.analyzer import analyze_records, parse_log_file
from backend.app.main import app


class AnalyzerTests(unittest.TestCase):
    def test_repeated_failed_authentication_is_prioritized(self):
        events = [
            {"source_ip": "192.0.2.9", "username": "alex", "event": "failed login"}
            for _ in range(5)
        ]

        result = analyze_records(events, "synthetic.json")

        self.assertEqual(result["scanned_records"], 5)
        self.assertEqual(result["severity_counts"]["high"], 5)
        self.assertTrue(all(item["title"] == "Repeated authentication failures" for item in result["findings"]))
        self.assertTrue(all(item["recommendation"] for item in result["findings"]))

    def test_single_authentication_failure_is_medium(self):
        result = analyze_records([{"message": "authentication failure", "user": "sample-user"}])

        self.assertEqual(result["severity_counts"]["medium"], 1)
        self.assertIn("successful login", result["findings"][0]["recommendation"])

    def test_clean_record_is_not_reported_as_a_finding(self):
        result = analyze_records([{"event": "scheduled backup completed successfully"}])

        self.assertEqual(result["findings"], [])
        self.assertIn("No events matched", result["summary"])

    def test_parses_wrapped_json_and_csv(self):
        json_rows = parse_log_file("events.json", b'{"events":[{"event":"login failed"}]}')
        csv_rows = parse_log_file("events.csv", b"time,client_ip,message\nnow,192.0.2.1,login failed\n")

        self.assertEqual(json_rows[0]["event"], "login failed")
        self.assertEqual(csv_rows[0]["client_ip"], "192.0.2.1")

    def test_rejects_bad_formats_and_invalid_json(self):
        with self.assertRaisesRegex(ValueError, "Upload a .json or .csv"):
            parse_log_file("events.txt", b"event")
        with self.assertRaisesRegex(ValueError, "Invalid JSON"):
            parse_log_file("events.json", b"{bad")


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_dashboard_and_static_application_are_served(self):
        self.assertEqual(self.client.get("/api/dashboard").status_code, 200)
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Sentinel AI", page.text)

    def test_upload_and_rule_based_assistant(self):
        upload = self.client.post(
            "/api/analyze",
            files={"file": ("sample.json", b'[{"source_ip":"192.0.2.8","event":"port scan detected"}]', "application/json")},
        )
        self.assertEqual(upload.status_code, 200)
        self.assertEqual(upload.json()["severity_counts"]["high"], 1)

        answer = self.client.post("/api/chat", json={"question": "Explain the findings", "findings": upload.json()["findings"]})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.json()["mode"], "rule-based")
        self.assertIn("high", answer.json()["answer"])

    def test_downloads_have_expected_formats(self):
        csv_response = self.client.get("/api/reports/export.csv")
        pdf_response = self.client.get("/api/reports/export.pdf")

        self.assertEqual(csv_response.status_code, 200)
        self.assertTrue(csv_response.text.startswith("alert_id,severity"))
        self.assertEqual(pdf_response.status_code, 200)
        self.assertTrue(pdf_response.content.startswith(b"%PDF-1.4"))

    def test_bad_upload_returns_actionable_error(self):
        response = self.client.post("/api/analyze", files={"file": ("bad.json", io.BytesIO(b"{bad"), "application/json")})

        self.assertEqual(response.status_code, 400)
        self.assertIn("Invalid JSON", response.json()["detail"])


if __name__ == "__main__":
    unittest.main()
