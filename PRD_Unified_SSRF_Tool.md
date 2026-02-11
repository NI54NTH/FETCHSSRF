# Product Requirements Document (PRD)

## SSRF Detection Tool (Logic-First, Request/Response Driven)

---

## 1. Purpose

Build a **reliable SSRF detection tool** that determines whether a backend server performs network requests based on user-controlled input, using **request and response behavior as the primary source of truth**.

The tool must:

* Work **without external callbacks (OOB)** by default
* Support **any target type** (web, API, GraphQL, async jobs)
* Separate **safe detection (VA)** from **controlled exploitation (PT)**
* Produce **evidence-backed, confidence-weighted findings**

---

## 2. Core Principle (Non-Negotiable)

> SSRF is inferred by **observable backend behavior changes**, not by payload assumptions.

The tool:

* Compares **baseline vs mutated requests**
* Infers SSRF only when differences **cannot be explained without a server-side network attempt**
* Never relies on frontend behavior, framework type, or reflection alone

---

## 3. Tool Architecture

### Final Decision: **2 Tools Only**

The web/API distinction is removed.

#### Tool 1: VA-Tool (Vulnerability Assessment)

* Safe detection only
* No exploitation
* No aggressive payloads
* Works without OOB

#### Tool 2: PT-Tool (Penetration Testing)

* Builds on VA results
* Controlled escalation
* Explicit user consent required

---

## 4. VA-Tool Logic Flow (Detection Engine)

### Step 0 — Baseline Capture

Send the original request and record:

* Status code
* Response time
* Response length
* Headers
* Error messages

This establishes **normal behavior**.

### Step 1 — Candidate Parameter Identification

Identify inputs that could influence backend fetching:

* URL-like parameters (`url`, `callback`, `image`, `link`)
* Nested JSON values
* Redirect targets
* Webhooks or import endpoints

No payloads yet. Identification only.

### Step 2 — Representation Mutation

Rewrite the **same destination** in a **different form**.

Examples:

* External URL → Internal IP
* Dotted IP → Integer-encoded IP
* HTTPS URL → Different protocol scheme

Purpose:
> Test whether the backend **normalizes and fetches input**, bypassing frontend assumptions.

### Step 3 — Mutated Request Execution

Send the mutated request and observe:

* Response time changes
* Error message semantics
* Status code changes
* Response body differences

### Step 4 — Differential Analysis

Compare baseline vs mutated response.

Backend SSRF is inferred when differences require:

* Network resolution
* Socket connection attempt
* Protocol parsing by server

Examples of valid signals:

* Timeouts vs fast responses
* “Connection refused”, “No route to host”
* Protocol-specific errors
* Internal content leakage

### Step 5 — Confidence Scoring

Assign confidence based on evidence strength:

* **HIGH**: Internal content returned
* **MEDIUM**: Consistent timing + network errors
* **LOW**: Weak or inconsistent signals
* **NONE**: No observable difference

VA-Tool **stops here**.

---

## 5. Optional OOB Enhancement (Not Required)

If explicitly allowed:

* Inject unique OOB payloads
* Use DNS/HTTP callbacks to **upgrade confidence**

OOB:

* Never defines SSRF existence
* Only strengthens already-inferred findings

---

## 6. PT-Tool Logic Flow (Impact Exploration)

PT-Tool **only runs after SSRF is inferred**.

### Step 6 — Controlled Confirmation

* Repeat tests
* Try alternate representations
* Reduce false positives

### Step 7 — Gated Escalation (Explicit User Action)

Escalation requires flags:

* `--tier 2`: Internal IPs, localhost services
* `--tier 3 --confirm`: Cloud metadata, containers

No silent escalation.

### Step 8 — Impact Assessment

Evaluate what was actually accessed:

* Internal admin panels
* Metadata endpoints
* Container APIs
* Configuration or secrets

---

## 7. SSRF Types Coverage (By Outcome)

The tool does **not hardcode SSRF types**. They emerge naturally from behavior.

| SSRF Type                | Detected By                          |
| ------------------------ | ------------------------------------ |
| Basic SSRF               | Internal content in response         |
| Blind SSRF               | Timing + error differences           |
| Response vs Non-Response | Confidence scoring                   |
| Protocol Abuse           | Backend protocol handling            |
| Cloud Metadata           | PT escalation + content check        |
| Containers               | PT escalation only                   |
| Firewall Bypass          | Backend reaching restricted networks |

---

## 8. Evidence Collection (Per Finding)

Each finding records:

* Baseline request/response
* Mutated request/response
* Observed signals
* Confidence level + reasoning
* Optional OOB proof
* Impact classification
* Reproduction steps

No assumptions. Everything observable.

---

## 9. Impact Classification (Assistive, Not Absolute)

Automated initial classification:

* **CRITICAL**: Credentials or sensitive secrets disclosed
* **HIGH**: Internal admin/services exposed
* **MEDIUM**: SSRF confirmed, no data leak
* **LOW**: Suspected SSRF with limited evidence

Analyst override always allowed.

---

## 10. What the Tool Explicitly Does NOT Do

* Claim SSRF without evidence
* Depend on OOB to function
* Auto-escalate cloud metadata to critical
* Promise WAF-universal bypass
* Use frontend framework logic for detection
* Output binary vulnerable / not vulnerable results

---

## 11. Success Criteria

* Works in OOB-restricted environments
* Low false positives
* Clear, reproducible evidence
* Safe for VA engagements
* Controlled power for PT engagements

---

## 12. Summary

> This tool detects SSRF by **inferring backend network behavior through request and response differences**, separates safe detection from controlled exploitation, and reports findings with evidence-based confidence rather than assumptions.
