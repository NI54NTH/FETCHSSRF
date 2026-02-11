import unittest
import json
import io
import sys
from unittest.mock import patch, MagicMock
from src.cli.integration import process_task
from src.core.detector import Finding, ResponseMetrics
from src.payloads.mutator import Payload
from src.core.differential import DifferentialSignal

class TestIntegrationCLI(unittest.TestCase):

    @patch('src.cli.integration.Detector')
    def test_process_task_ssrf_finding(self, MockDetector):
        # Setup Mock Finding
        finding = Finding(
            target_url="http://example.com/api?url=...",
            payload=Payload("http://127.0.0.1", "INTERNAL", "Loopback"),
            confidence="HIGH",
            signals=[DifferentialSignal("CONTENT", "Internal Keyword", "HIGH")],
            baseline_metrics=ResponseMetrics(200, 50, 100, {}, "", None),
            mutation_metrics=ResponseMetrics(200, 150, 500, {}, "root:x:0:0", None)
        )
        
        # Configure Mock Detector to yield this finding
        mock_instance = MockDetector.return_value
        mock_instance.scan.return_value = iter([finding])

        # Prepare input payload
        payload = {
            "url": "http://example.com/api?url=test",
            "method": "POST",
            "headers": {"Authorization": "Bearer 123"},
            "body": "data"
        }

        # Capture stdout
        captured_output = io.StringIO()
        sys.stdout = captured_output
        
        # Run process_task
        process_task(payload)
        
        # Reset stdout
        sys.stdout = sys.__stdout__
        
        # Verify Output JSON
        output = captured_output.getvalue().strip()
        self.assertTrue(output, "Should produce output")
        
        result = json.loads(output)
        self.assertEqual(result["vulnerability_name"], "Server-Side Request Forgery")
        self.assertEqual(result["confidence"], "HIGH")
        self.assertEqual(result["evidence"]["response_status"], 200)

        # Verify Mock Call (ensure it used context)
        mock_instance.scan.assert_called_with(
            "http://example.com/api?url=test", 
            method="POST", 
            headers={"Authorization": "Bearer 123"}, 
            body="data"
        )

    @patch('src.cli.integration.Detector')
    def test_process_task_no_finding(self, MockDetector):
        # Configure Mock Detector to yield NOTHING
        mock_instance = MockDetector.return_value
        mock_instance.scan.return_value = iter([])

        payload = {"url": "http://secure.com"}
        
        captured_output = io.StringIO()
        sys.stdout = captured_output
        process_task(payload)
        sys.stdout = sys.__stdout__
        
        output = captured_output.getvalue().strip()
        self.assertEqual(output, "", "Should produce no output for no findings")

if __name__ == '__main__':
    unittest.main()
