# VirusTotal API v3 Guide for repo-cli

## Base Configuration
* **Base URL:** `https://www.virustotal.com/api/v3`
* **Authentication:** Header `x-apikey: <YOUR_API_KEY>`

## 1. File Lookup (The "Fast Check")
**Endpoint:** `GET /files/{id}`
* **ID:** The SHA-256 hash of the file.
* **Purpose:** Retrieve existing intelligence, reputation, and metadata.

### Critical Response Fields (JSON Path)
The agent must parse and display these specific fields from the `data.attributes` object:

| Field Path | Purpose |
| :--- | :--- |
| `last_analysis_stats` | Dictionary containing `malicious`, `suspicious`, `harmless`, `undetected`. **(CRITICAL TOLLGATE SIGNAL)** |
| `last_analysis_results` | Dictionary of engine results. Used to list specific malicious engines. |
| `reputation` | Integer. Community score. |
| `total_votes` | Dictionary with `harmless` and `malicious` vote counts. |
| `times_submitted` | Integer. Number of times the file has been submitted. |
| `first_submission_date` | Timestamp. When the file was first seen by VirusTotal. |
| `tags` | List of strings. Checked for CVE patterns (e.g., CVE-2021-44228). |
| `popular_threat_classification.suggested_threat_label` | String. E.g., `trojan.emotet`. (May be null). |
| `signature_info` | Object. Check `verified` (bool), `product`, and `description`. |
| `crowdsourced_yara_results` | List of objects. Scanned for CVE references in rule names/descriptions. |
| `sigma_analysis_results` | List of objects. Count the length of this list. |
| `meaningful_name` | String. The file name VT believes is most accurate. |
| `names` | List of strings. All file names seen for this hash. |

---

## 2. File Upload (The "New Binary" Workflow)
**Endpoint:** `POST /files`
* **Headers:** `x-apikey`
* **Body:** `file` (multipart/form-data).
* **Constraint:** Max 32MB (Sufficient for this PoC).
* **Response:** Returns a JSON object containing `data.id`. **This is the Analysis ID**, NOT the file hash.

---

## 3. Analysis Monitoring (Polling)
**Endpoint:** `GET /analyses/{id}`
* **ID:** The Analysis ID returned from the Upload step.
* **Logic:** Poll this endpoint every 15-30 seconds.
* **Completion Condition:** Wait until `data.attributes.status` == `"completed"`.
* **Next Step:** Once completed, DO NOT use the analysis results. Instead, re-run the **File Lookup** (Endpoint 1) using the file's SHA-256 hash to get the full, enriched report (tags, signatures, etc.).