# GEMINI Project Log - Unified SSRF Tool (CLI-Based)

**Project Goal:** Build an enterprise-grade SSRF detection tool ("Measurement Instrument") for VAPT.
**Role:** Technical Partner / Security Architect.
**Architecture:** CLI-First, Request-Response Driven.
**Tools:** 2 Unified Binaries (VA-Tool, PT-Tool).

---

## 1. Core Decisions (LOCKED)

- **Logic-First:** Detection relies on observable backend behavior (timing, errors, response shape), NOT payload assumptions.
- **No OOB Dependency:** Works fully without external callbacks. OOB is an optional confidence booster only.
- **No "Web vs API":** Tools are split by **Safety Profile** (VA vs PT), not target technology.
- **CLI-Based:** Designed for pipeline integration (`cat targets.txt | ssrf-tool`).
- **Evidence-Backed:** Findings are scored (Low/Medium/High/Critical) based on proof, avoiding binary claims.

---

## 2. Tool Architecture

### Tool 1: `ssrf-va` (VA-Tool)

- **Purpose:** Safe detection.
- **Capabilities:** Differential analysis, benign mutations.
- **Constraints:** No internal IPs, no metadata endpoints, no protocol smuggling.

### Tool 2: `ssrf-pt` (PT-Tool)

- **Purpose:** Advanced exploitation.
- **Capabilities:** Internal network scanning, cloud metadata, protocol abuse.
- **Safety:** Requiring explicit flags (e.g., `--tier 2`, `--confirm`) for dangerous actions.

---

## 3. Current Status (As of Session End)

- [x] **Reference Analysis:** Analyzed 4 reference docs (theory, bypasses, draft PRD).
- [x] **Architectural Alignment:** Pivoted from "Web/API" to "VA/PT" logic.
- [x] **PRD Finalized:** `PRD_Unified_SSRF_Tool.md` created and approved.
- [x] **Cleanup:** Deprecated comparison docs removed.
- [x] **Development:**
  - [x] Project Scaffolding (`pyproject.toml`, `README.md`, `src/`)
  - [x] Core Engine (`requester.py`, `differential.py`)
  - [x] Payload Mutator (`SAFE`, `INTERNAL`, `METADATA` categories)
  - [x] CLI Entry Points (`ssrf-va`, `ssrf-pt`)
  - [x] Unit Tests (`tests/test_differential.py` passing)
  - [x] **Enterprise Integration:** Added `ssrf-integration` CLI with JSON payload support.
  - [x] **Reporting:** Implemented Vulnerability Classification & Automated PoC Generation.
  - [x] **Parameter Discovery:** Auto-Fuzzing for bare URLs (e.g. `?url=`, `?dest=`).
  - [x] **Endpoint Discovery:** Auto-Fuzzing for common paths (e.g. `/fetch`, `/proxy`).
  - [x] **Vulnerability Lab:** Enhanced `vulnerable_app.py` with Full Read, Blind, Error, and Header SSRF.
  - [x] **Form Discovery:** HTML form parsing and automatic testing of form inputs.
  - [x] **Interactive CLI:** `vassrf.py` with menu-driven interface, deduplication, and detailed reporting.
  - [x] **Advanced Scans:** Integrated `SCHEMES` (file, gopher, etc.), `BYPASS` (IPv6, Encodings), and `CUSTOM` wordlists.
  - [x] **Cloud Expansion:** Added 40+ metadata endpoints for AWS, GCP, Azure, Docker, K8s, etc.
  - [x] **JSON/POST Discovery:** Implemented blind SSRF detection for JSON API endpoints (`api/check-status`).

---

## 4. Next Steps (Development Phase)

1. **Exploitation Module:** Integrate SSRFmap-like logic (Redis, AWS, Gopher).
2. **Add OOB Support:** Implement `OOBClient` for DNS callbacks (currently stubbed).
3. **Expand Payloads:** Add more bypass techniques for PT mode.

---

**Note to Future Sessions:**
Resume from **Step 4 (Development Phase)**. The PRD is the single source of truth. Do not reinvent the architecture.
