import unittest
from src.core.differential import DifferentialAnalyzer, DifferentialSignal
from src.core.requester import ResponseMetrics

class TestDifferentialAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = DifferentialAnalyzer()
        
        # Common Baseline: 200 OK, 200ms
        self.baseline = ResponseMetrics(
            status_code=200,
            response_time_ms=200.0,
            content_length=5000,
            headers={},
            body="<html>...</html>",
            error=None,
            original_url="http://example.com"
        )

    def test_timeout_differential(self):
        """Test that a timeout vs successful baseline triggers a signal"""
        mutation = ResponseMetrics(
            status_code=0,
            response_time_ms=5000.0, # Timeout often takes longer
            content_length=0,
            headers={},
            body="",
            error="Timeout",
            original_url="http://example.com?url=http://10.0.0.1"
        )
        
        signals = self.analyzer.compare(self.baseline, mutation)
        self.assertTrue(any(s.signal_type == "TIMING" for s in signals))
        # Logic aggregates 2 MEDIUM signals (Error + Time Diff) -> HIGH
        self.assertEqual(self.analyzer.calculate_confidence(signals), "HIGH")

    def test_connection_refused(self):
        """Test that connection refused error triggers a signal"""
        mutation = ResponseMetrics(
            status_code=0,
            response_time_ms=50.0,
            content_length=0,
            headers={},
            body="",
            error="Connection Refused", 
            original_url="http://example.com?url=http://127.0.0.1:22"
        )
        signals = self.analyzer.compare(self.baseline, mutation)
        self.assertTrue(any(s.signal_type == "ERROR" for s in signals))
        self.assertEqual(self.analyzer.calculate_confidence(signals), "MEDIUM")

    def test_internal_content(self):
        """Test that detecting internal keywords triggers HIGH confidence"""
        mutation = ResponseMetrics(
            status_code=200,
            response_time_ms=210.0,
            content_length=500,
            headers={},
            # Body must contain one of ["root:", "aws-portal", "metadata", "ssh-rsa"]
            body='{"instance-id": "i-1234567890abcdef0", "aws-portal": "true"}',
            error=None,
            original_url="http://example.com?url=http://169.254.169.254/latest/meta-data/"
        )
        # We need a baseline that DOESN'T have this content.
        # Our baseline is generic HTML.
        
        # DifferentialAnalyzer content check relies on keyword matching in MUTATION body
        signals = self.analyzer.compare(self.baseline, mutation)
        self.assertTrue(any(s.signal_type == "CONTENT" for s in signals))
        self.assertEqual(self.analyzer.calculate_confidence(signals), "HIGH")

    def test_no_difference(self):
        """Test that similar responses trigger no signal"""
        mutation = ResponseMetrics(
            status_code=200,
            response_time_ms=210.0, # Slight variance
            content_length=5000,
            headers={},
            body="<html>...</html>",
            error=None,
            original_url="http://example.com"
        )
        signals = self.analyzer.compare(self.baseline, mutation)
        self.assertEqual(len(signals), 0)
        self.assertEqual(self.analyzer.calculate_confidence(signals), "NONE")

if __name__ == '__main__':
    unittest.main()
