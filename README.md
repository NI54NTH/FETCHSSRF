# SSRF Measurement Instrument

An enterprise-grade, logic-first SSRF detection tool designed for precision. It operates on the principle of **Request/Response Differential Analysis** rather than blind payload spraying.

## 🛠️ Installation & Usage

You have two ways to run the tool.

### Option 1: Install (Recommended)

This installs the `ssrf-va` and `ssrf-pt` commands globally in your environment.

```bash
# Clone the repository
git clone https://github.com/your-org/ssrf-tool.git
cd ssrf-tool

# Install in editable mode
pip install -e .

# Run
ssrf-va --target "http://example.com"
```

### Option 2: Run Manually (No Install)

If you want to run the python scripts directly without installing:

```bash
# Run VA Tool (Safe)
python3 -m src.cli.va_cli --target "http://example.com"

# Run PT Tool (Advanced)
python3 -m src.cli.pt_cli --target "http://example.com" --tier 2
```

---

## 🛡️ Tool 1: ssrf-va (Vulnerability Assessment)

**Purpose:** Safe detection only. No internal network scanning. No metadata capability.
**Use Case:** Initial discovery, automated pipelines, compliance scans.

### Usage

**1. Scan a single URL:**

```bash
ssrf-va --target "http://example.com/page?url=test"
# OR (Manual)
python3 -m src.cli.va_cli --target "http://example.com/page?url=test"
```

**2. Scan a list of URLs (Pipeline Mode):**

```bash
cat urls.txt | ssrf-va
```

*Tip: Works great with tools like `gau` or `waybackurls`.*

**3. Output as JSON (for processing):**

```bash
ssrf-va --target "http://example.com" --json | jq .
```

### What it checks

* **Differential Analysis:** Compares baseline response vs. mutated injection.
* **Timeouts:** Detects backend connection attempts.
* **Error Messages:** Identifies "Connection Refused" or protocol errors.

---

## ⚔️ Tool 2: ssrf-pt (Penetration Testing)

**Purpose:** Advanced verification and exploitation.
**Use Case:** Manual testing, Red Teaming, confirming impact.

### Usage

**1. Tier 1 (Safe Mode - Same as VA):**

```bash
ssrf-pt --target "http://example.com" --tier 1
# OR (Manual)
python3 -m src.cli.pt_cli --target "http://example.com" --tier 1
```

**2. Tier 2 (Internal Network Scanning):**

* Injects 127.0.0.1, localhost, 0.0.0.0, and common ports (22, 80, 8080, etc.).
* Uses bypass techniques (Decimal IPs, IPv6).

```bash
ssrf-pt --target "http://example.com" --tier 2
```

**3. Tier 3 (Cloud Metadata & Containers):**

* **Requires Confirmation flag (`--confirm`)**.
* Attempts to retrieve AWS/GCP/Azure metadata.

```bash
ssrf-pt --target "http://example.com" --tier 3 --confirm
```

---

## 🤖 Automation Mode (Enterprise Integration)

**Purpose:** Integrate with CI/CD pipelines or other security tools.
**Input:** JSON Task Payload (contains method, headers, body).
**Output:** JSON Finding Object.

### Usage

**1. Create a task payload (e.g., `task.json`):**

```json
{
    "url": "http://example.com/api",
    "method": "POST",
    "headers": {"Cookie": "session=123"},
    "body": "url=http://..."
}
```

**2. Run Integration Tool:**

```bash
# From file
python3 -m src.cli.integration --json-file task.json

# From stdin (Pipeline)
cat task.json | python3 -m src.cli.integration
```

**3. Output Format:**

```json
{
  "vulnerability_name": "Server-Side Request Forgery",
  "endpoint": "http://example.com/api",
  "parameter": "url",
  "payload": "http://127.0.0.1",
  "evidence": { ... },
  "confidence": "HIGH"
}
```

---

## 📊 Understanding the Output

The tool provides evidence-based confidence scoring and vulnerability classification:

* **Vulnerability Types:**
  * **Full Read:** Server returned data (Status 200). Likely can read files/metadata.
  * **Blind (Time-Based):** Request worked but no content returned (inferred from delay).
  * **Error-Based:** Server threw a specific error confirming the internal host exists.

* **Confidence Levels:**
  * **[NONE]**: No significant difference observed.
  * **[LOW]**: Minor timing variance or ambiguous errors.
  * **[MEDIUM]**: Strong timing difference (>2s) or clear network error ("Connection Refused").
  * **[HIGH]**: Internal content returned (e.g., "root:", "ami-id") or OOB callback received.

### Example Output

```text
[HIGH] Full Read (Sensitive Data) SSRF Detected on http://example.com?url=...
  Confidence: HIGH
  Payload: http://169.254.169.254/latest/meta-data/ (METADATA)

Metric      Baseline    Mutation
Status      200         200
Time (ms)   150         210
Length      5200        515

Reasoning & Evidence:
  - The response contains the sensitive keyword 'ami-id', which strongly suggests successful internal file read or metadata access.

Reproduce with curl:
curl -X GET 'http://example.com?url=http://169.254.169.254/latest/meta-data/'
```

## ⚠️ Disclaimer

This tool is a measurement instrument. It does not exploit vulnerabilities automatically. Use responsibly and only on authorized targets.
