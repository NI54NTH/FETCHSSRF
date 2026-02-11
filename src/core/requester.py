import requests
import time
from dataclasses import dataclass
from typing import Dict, Optional, Any
from urllib3.exceptions import InsecureRequestWarning

# Suppress insecure request warnings for VAPT tools
requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)

@dataclass
class ResponseMetrics:
    status_code: int
    response_time_ms: float
    content_length: int
    headers: Dict[str, str]
    body: str
    error: Optional[str] = None
    original_url: str = ""

class Requester:
    def __init__(self, timeout: int = 10, user_agent: str = "SSRF-Measurement-Instrument/1.0"):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.session.verify = False  # Ignore SSL errors for testing

    def send_request(self, url: str, method: str = "GET", data: Any = None, headers: Dict = None) -> ResponseMetrics:
        start_time = time.time()
        error = None
        resp = None
        
        # Merge session headers with custom headers if provided
        request_headers = self.session.headers.copy()
        if headers:
            request_headers.update(headers)

        try:
            resp = self.session.request(
                method=method,
                url=url,
                data=data,
                headers=request_headers, # Use merged headers
                timeout=self.timeout,
                allow_redirects=False # Important for SSRF to see redirects
            )
            # Force read content to measure length
            _ = resp.content
        except requests.exceptions.Timeout:
            error = "Timeout"
        except requests.exceptions.ConnectionError:
            error = "Connection Refused/Error"
        except requests.exceptions.RequestException as e:
            error = str(e)
        
        end_time = time.time()
        duration_ms = (end_time - start_time) * 1000

        if resp is not None:
            return ResponseMetrics(
                status_code=resp.status_code,
                response_time_ms=duration_ms,
                content_length=len(resp.content),
                headers=dict(resp.headers),
                body=resp.text,
                error=error,
                original_url=url
            )
        else:
            return ResponseMetrics(
                status_code=0,
                response_time_ms=duration_ms,
                content_length=0,
                headers={},
                body="",
                error=error,
                original_url=url
            )
