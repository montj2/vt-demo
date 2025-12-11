import typer
import requests
import hashlib
import time
from datetime import datetime
import os
import sys
import re
from dotenv import load_dotenv
from rich.console import Console, Group
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.text import Text
from rich import print as rprint
from typing import Optional

app = typer.Typer(help="repo-cli: Secure Binary Procurement Tool")
load_dotenv()
console = Console()

VT_API_KEY = os.environ.get("VT_API_KEY")
VT_BASE_URL = "https://www.virustotal.com/api/v3"

def get_file_hash(filepath: str) -> str:
    """Calculates SHA256 hash of a file."""
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        # Read and update hash string value in blocks of 4K
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def get_headers():
    if not VT_API_KEY:
        console.print("[bold red]Error:[/bold red] VT_API_KEY environment variable not set.")
        sys.exit(1)
    return {"x-apikey": VT_API_KEY}

def get_file_report(file_hash: str):
    """Retrieves file report from VirusTotal."""
    url = f"{VT_BASE_URL}/files/{file_hash}"
    response = requests.get(url, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    elif response.status_code == 404:
        return None
    else:
        console.print(f"[bold red]API Error:[/bold red] {response.status_code} - {response.text}")
        sys.exit(1)

def upload_file(filepath: str):
    """Uploads file to VirusTotal."""
    url = f"{VT_BASE_URL}/files"
    
    with open(filepath, "rb") as f:
        files = {"file": (os.path.basename(filepath), f)}
        response = requests.post(url, headers=get_headers(), files=files)
    
    if response.status_code == 200:
        return response.json()["data"]["id"]
    else:
        console.print(f"[bold red]Upload Error:[/bold red] {response.status_code} - {response.text}")
        sys.exit(1)

def poll_analysis(analysis_id: str):
    """Polls analysis status until completed."""
    url = f"{VT_BASE_URL}/analyses/{analysis_id}"
    while True:
        response = requests.get(url, headers=get_headers())
        if response.status_code == 200:
            status = response.json()["data"]["attributes"]["status"]
            if status == "completed":
                return
        else:
             console.print(f"[bold red]Polling Error:[/bold red] {response.status_code} - {response.text}")
             sys.exit(1)
        time.sleep(15)

def evaluate_risk(attributes):
    """Evaluates risk based on VT attributes."""
    stats = attributes.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    tags = attributes.get("tags", [])
    signature = attributes.get("signature_info", {})
    
    critical_tags = {"exploit", "ransomware", "trojan", "phishing"}
    
    # Logic
    if malicious > 0:
        return "BLOCK", "Malicious detections found."
    
    found_critical_tags = set(tags).intersection(critical_tags)
    if found_critical_tags:
         return "BLOCK", f"Critical tags found: {', '.join(found_critical_tags)}"

    verified = signature.get("verified")
    if verified is False or verified is None:
        return "WARN", "Signature unverified or missing."

    return "PASS", "Tollgate passed."

def extract_cves(attributes):
    """Extracts CVEs from various attributes."""
    cves = set()
    cve_pattern = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
    
    # 1. Check Tags
    for tag in attributes.get("tags", []):
        matches = cve_pattern.findall(tag)
        cves.update([m.upper() for m in matches])
        
    # 2. Check YARA Rules
    for rule in attributes.get("crowdsourced_yara_results", []):
         text = f"{rule.get('rule_name', '')} {rule.get('ruleset_name', '')} {rule.get('description', '')}"
         matches = cve_pattern.findall(text)
         cves.update([m.upper() for m in matches])
         
    # 3. Check AV Results
    for result in attributes.get("last_analysis_results", {}).values():
        text = result.get("result", "")
        if text:
            matches = cve_pattern.findall(text)
            cves.update([m.upper() for m in matches])
            
    return sorted(list(cves))

def display_dashboard(filepath: str, file_hash: str, attributes: dict):
    """Renders the security dashboard using Rich."""
    filename = os.path.basename(filepath)
    
    console.print(Panel(f"[bold blue]repo-cli Security Gate[/bold blue]\nFile: {filename}\nSHA-256: {file_hash[:64]}...", title="Analysis Report", expand=False))
    
    # Panel 1: Security Signal
    stats = attributes.get("last_analysis_stats", {})
    threat_label = attributes.get("popular_threat_classification", {}).get("suggested_threat_label")
    
    table = Table(title="Scan Results", show_header=True, header_style="bold magenta")
    table.add_column("Category", style="cyan")
    table.add_column("Count", justify="right")
    
    table.add_row("Malicious", f"[red]{stats.get('malicious', 0)}[/red]")
    table.add_row("Suspicious", f"[yellow]{stats.get('suspicious', 0)}[/yellow]")
    table.add_row("Harmless", f"[green]{stats.get('harmless', 0)}[/green]")
    table.add_row("Undetected", str(stats.get("undetected", 0)))

    reputation = attributes.get("reputation", 0)
    total_votes = attributes.get("total_votes", {})
    
    panel1_content = [table]
    
    # Community Score & Votes
    score_color = "green" if reputation >= 0 else "red"
    panel1_content.append(Text(f"\nCommunity Score: {reputation}", style=f"bold {score_color}"))
    panel1_content.append(Text(f"Votes: 👍 {total_votes.get('harmless', 0)}  👎 {total_votes.get('malicious', 0)}", style="dim"))

    if threat_label:
        panel1_content.append(Text(f"\nThreat Label: {threat_label}", style="bold red"))
    else:
        panel1_content.append(Text("\nNo specific threat label suggested.", style="green"))

    # Malicious Engines
    malicious_engines = [
        engine for engine, result in attributes.get("last_analysis_results", {}).items()
        if result.get("category") == "malicious"
    ]
    
    if malicious_engines:
        if len(malicious_engines) > 5:
            engines_display = ", ".join(malicious_engines[:5]) + f", and {len(malicious_engines) - 5} more..."
        else:
            engines_display = ", ".join(malicious_engines)
        panel1_content.append(Text(f"\nDetections: {engines_display}", style="red"))
        
    console.print(Panel(Group(*panel1_content), title="[bold]Security Signal[/bold]", border_style="blue"))
    if threat_label:
        console.print(f"[bold red]Threat Label: {threat_label}[/bold red]")


    # Panel 2: Intelligence
    tags = attributes.get("tags", [])
    top_tags = tags[:5]
    tags_markup = " ".join([f"[reverse]{tag}[/reverse]" for tag in top_tags])
    
    yara_rules = len(attributes.get("crowdsourced_yara_results", []))
    sigma_rules = len(attributes.get("sigma_analysis_results", []))
    
    
    times_submitted = attributes.get("times_submitted", 0)
    
    cves = extract_cves(attributes)
    cve_display = ""
    if cves:
        cve_display = f"\n[bold red]CVEs Detected: {', '.join(cves)}[/bold red]"
    
    console.print(Panel(
        f"Tags: {tags_markup}\n"
        f"YARA Rules Matched: {yara_rules}\n"
        f"Sigma Rules Matched: {sigma_rules}\n"
        f"Times Submitted: {times_submitted}"
        f"{cve_display}",
        title="[bold]Intelligence[/bold]", border_style="yellow"
    ))

    # Panel 3: Identity
    signature = attributes.get("signature_info", {})
    verified = signature.get("verified")
    verified_icon = "✅" if verified else "❌"
    
    original_name = attributes.get("original_name", "N/A") # using original_name if distinct from attributes.names? API guide says 'meaningful_name' or 'names'? Let's stick to API guide slightly or attributes available.
    # API Guide says: useful fields: meaningful_name, names. Guide doesn't explicitly guarantee 'original_name'.
    # Checking Guide again... "meaningful_name" (String). "names" (List).
    # "Original Name" vs "File Name" was requested in instructions. I'll use meaningful_name as proxy for "Original/True" name if available.
    
    
    meaningful_name = attributes.get("meaningful_name", "Unknown")
    
    first_seen_ts = attributes.get("first_submission_date")
    first_seen_str = datetime.fromtimestamp(first_seen_ts).strftime('%Y-%m-%d %H:%M:%S') if first_seen_ts else "Unknown"

    console.print(Panel(
        f"Signature Verified: {verified_icon}\n"
        f"File Name: {filename}\n"
        f"Likely Name: {meaningful_name}\n"
        f"First Seen: {first_seen_str}",
        title="[bold]Identity[/bold]", border_style="green"
    ))

    return evaluate_risk(attributes)

@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    procure_binary: Optional[str] = typer.Option(None, "--procure-binary", help="Path to the binary file to procure.")
):
    """
    repo-cli: Secure Binary Procurement Tool
    """
    if ctx.invoked_subcommand is None:
        if procure_binary:
            process_file(procure_binary)
        else:
            console.print(ctx.get_help())
            raise typer.Exit(code=0)

def process_file(filepath: str):
    """
    Securely procure a binary by vetting it against VirusTotal Intelligence.
    """
    if not os.path.exists(filepath):
        console.print(f"[bold red]Error:[/bold red] File not found: {filepath}")
        raise typer.Exit(code=1)

    file_hash = get_file_hash(filepath)
    
    with console.status(f"[bold green]Checking VirusTotal for {os.path.basename(filepath)}...[/bold green]"):
        report = get_file_report(file_hash)

    if not report:
        # 404 - New File Workflow
        with console.status("[bold yellow]Artifact unknown to Global Intelligence. Uploading for analysis...[/bold yellow]") as status:
            analysis_id = upload_file(filepath)
            status.update("[bold yellow]Waiting for analysis completion (polling)...[/bold yellow]")
            poll_analysis(analysis_id)
            status.update("[bold green]Analysis complete. Retrieving report...[/bold green]")
            report = get_file_report(file_hash)
            
            if not report:
                 console.print("[bold red]Error:[/bold red] Failed to retrieve report after analysis.")
                 raise typer.Exit(code=1)

    attributes = report["data"]["attributes"]
    
    # Display Dashboard
    decision, reason = display_dashboard(filepath, file_hash, attributes)
    
    # Final Action
    if decision == "PASS" or decision == "WARN":
        if decision == "WARN":
             console.print(Panel(f"[bold yellow]WARNING: {reason}[/bold yellow]", border_style="yellow"))
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
        ) as progress:
            task = progress.add_task("[green]Tollgate Passed. Simulating upload to Artifactory...", total=None)
            time.sleep(2) # Visual effect
        
        console.print("[bold green]Artifact successfully procured.[/bold green]")
        raise typer.Exit(code=0)
        
    else: # BLOCK
        console.print(Panel(f"[bold white on red]SECURITY TOLLGATE BLOCKED[/bold white on red]\nReason: {reason}", style="bold red"))
        raise typer.Exit(code=1)

if __name__ == "__main__":
    app()
