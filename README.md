# repo-cli: Secure Binary Procurement PoC

## Overview
`repo-cli` is a proof-of-concept command-line tool designed to demonstrate a secure "Tollgate" for binary procurement. Instead of blindly downloading libraries or executables, this tool acts as a gatekeeper.

It uses the **VirusTotal API v3** to:
1.  **Identify** binaries via Hash.
2.  **Scan** unknown binaries dynamically.
3.  **Evaluate** binaries against a strict security policy (Malware free, Signed, Trusted).
4.  **Enrich** the output with behavioral tags and threat intelligence.

## Goals
The goal of this PoC is to demonstrate to leadership that we can build a high-fidelity security gate without expensive, heavy enterprise tooling, simply by leveraging crowd-sourced intelligence.

## Setup
1.  **Environment:** Python 3.10+
2.  **Install Dependencies:**
    ```bash
    pip install -r requirements.txt
    ```
3.  **Configuration:**
    Create a `.env` file in the root directory and add your VirusTotal API key:
    ```bash
    VT_API_KEY="your_api_key_here"
    ```

## Usage
To securely procure a binary:

```bash
python repo_cli.py --procure-binary /path/to/local/file.exe
```

## Features
*   **Hash Lookup**: fast check against VirusTotal database.
*   **Automatic Upload**: if the file is unknown, it's uploaded and analyzed.
*   **Rich Dashboard**:
    *   **Security Signal**: Malicious/Suspicious counts, Threat Labels, and specific Malicious Engines.
    *   **Intelligence**: Tags, YARA/Sigma rules, and **CVE mitigation** (Log4Shell etc.).
    *   **Community Info**: Reputation scores, Votes, and file popularity (Times Submitted).
    *   **Identity**: Signature verification and file history (First Seen).
> [!NOTE]
> **To Mark:**
> You asked about where we get the CVEs. The standard VT API response doesn't always list them in a dedicated field.
> We implemented a custom scanner in `repo_cli.py` that hunts for `CVE-YYYY-NNNN` patterns in:
> 1.  **Tags**
> 2.  **YARA Rule Names & Descriptions**
> 3.  **AV Detection Names**
>
> This allows us to catch things like Log4Shell even if it's only mentioned in a YARA rule description.

![Repo CLI Dashboard](Output.png)

*   **Policy Enforcement**: Automatically blocks binaries with detections or critical tags.
