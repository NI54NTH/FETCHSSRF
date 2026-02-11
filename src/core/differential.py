from dataclasses import dataclass
from .requester import ResponseMetrics
from typing import List, Tuple

@dataclass
class DifferentialSignal:
    signal_type: str  # TIMING, ERROR, STATUS, CONTENT
    description: str
    confidence_contribution: str # LOW, MEDIUM, HIGH

class DifferentialAnalyzer:
    def __init__(self):
        pass

    def compare(self, baseline: ResponseMetrics, mutated: ResponseMetrics) -> List[DifferentialSignal]:
        signals = []
        
        # 1. Error Semantics Analysis
        if baseline.error is None and mutated.error is not None:
            # Baseline worked, mutation failed
            if "Timeout" in mutated.error:
                 signals.append(DifferentialSignal(
                    signal_type="TIMING", 
                    description=f"The server timed out ({self._format_time(mutated.response_time_ms)}) when connecting to the injected host, compared to the baseline ({self._format_time(baseline.response_time_ms)}). This suggests it is trying to open a connection.",
                    confidence_contribution="MEDIUM"
                ))
            elif "Connection Refused" in mutated.error:
                signals.append(DifferentialSignal(
                    signal_type="ERROR",
                    description="The server reported a 'Connection Refused' error. This confirms it tried to connect to the injected Closed Port on the Loopback/Internal IP.",
                    confidence_contribution="MEDIUM"
                ))
            else:
                 signals.append(DifferentialSignal(
                    signal_type="ERROR",
                    description=f"The server returned a new error for the injected URL: {mutated.error}",
                    confidence_contribution="LOW"
                ))

        # 2. Timing Analysis (if no errors or both success)
        # Identify significant deviation (e.g. > 3x baseline or > 2000ms diff)
        time_diff = mutated.response_time_ms - baseline.response_time_ms
        if time_diff > 2000 and mutated.response_time_ms > (baseline.response_time_ms * 3):
             signals.append(DifferentialSignal(
                signal_type="TIMING",
                description=f"Response time increased significantly (+{time_diff:.0f}ms). This delay often indicates the server is waiting for a connection to the injected host.",
                confidence_contribution="MEDIUM"
            ))

        # 3. Status Code Analysis
        if baseline.status_code != mutated.status_code:
            # If internal IP returns 200 but baseline 404/403, interesting
            if mutated.status_code == 200 and baseline.status_code != 200:
                 signals.append(DifferentialSignal(
                    signal_type="STATUS",
                    description=f"The server returned 200 OK for the injected URL, whereas the baseline failed ({baseline.status_code}). This indicates the server successfully fetched the upstream resource.",
                    confidence_contribution="MEDIUM"
                ))
            elif mutated.status_code in [500, 502, 503, 504]:
                 signals.append(DifferentialSignal(
                    signal_type="STATUS",
                    description=f"The server returned a server error ({mutated.status_code}) for the injected payload. This might indicate the backend failed to process the upstream response.",
                    confidence_contribution="LOW"
                ))

        # 4. Content Analysis
        content_signals = self.analyze_content(mutated)
        signals.extend(content_signals)
        
        return signals

    def analyze_content(self, response: ResponseMetrics) -> List[DifferentialSignal]:
        signals = []
        internal_keywords = ["root:", "aws-portal", "metadata", "ssh-rsa", "admin"]
        if response.body:
            for keyword in internal_keywords:
                if keyword in response.body.lower():
                     signals.append(DifferentialSignal(
                        signal_type="CONTENT",
                        description=f"The response contains the sensitive keyword '{keyword}', which strongly suggests successful internal file read or metadata access.",
                        confidence_contribution="HIGH"
                    ))
        return signals

    def _format_time(self, ms: float) -> str:
        return f"{ms:.0f}ms"

    def calculate_confidence(self, signals: List[DifferentialSignal]) -> str:
        if not signals:
            return "NONE"
        
        levels = [s.confidence_contribution for s in signals]
        if "HIGH" in levels:
            return "HIGH"
        if levels.count("MEDIUM") >= 2:
            return "HIGH"
        if "MEDIUM" in levels:
            return "MEDIUM"
        return "LOW"
