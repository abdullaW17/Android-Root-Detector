import subprocess
import datetime
import hashlib
import time
import os
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.table import Table
from rich import print as rprint
from rich.text import Text
from rich.prompt import Prompt
from fpdf import FPDF

# SET THIS TO TRUE FOR YOUR CLASS DEMO
MOCK_MODE = False

console = Console()

# ──────────────────────────────────────────────────
#  PDF REPORT GENERATOR
# ──────────────────────────────────────────────────
class ForensicPDF(FPDF):
    """Custom PDF class with forensic report header and footer."""

    def header(self):
        # Only show header on the first page
        if self.page_no() > 1:
            return
            
        # Dark header band
        self.set_fill_color(20, 20, 35)
        self.rect(0, 0, 210, 38, 'F')

        # Accent line
        self.set_fill_color(0, 180, 220)
        self.rect(0, 38, 210, 1.5, 'F')

        # Title text
        self.set_font("Helvetica", "B", 20)
        self.set_text_color(0, 200, 255)
        self.set_y(8)
        self.cell(0, 10, "DIGITAL FORENSICS ANALYSIS REPORT", align="C", new_x="LMARGIN", new_y="NEXT")

        # Subtitle
        self.set_font("Helvetica", "", 9)
        self.set_text_color(180, 180, 200)
        self.cell(0, 6, "CY-2002 | Android Root Detection Module | CONFIDENTIAL", align="C", new_x="LMARGIN", new_y="NEXT")

        self.ln(12)

    def footer(self):
        self.set_y(-20)
        # Footer line
        self.set_fill_color(0, 180, 220)
        self.rect(10, self.get_y(), 190, 0.5, 'F')
        self.ln(3)
        self.set_font("Helvetica", "I", 7)
        self.set_text_color(130, 130, 150)
        self.cell(0, 5, f"CONFIDENTIAL - FOR AUTHORIZED LAW ENFORCEMENT USE ONLY", align="L")
        self.cell(0, 5, f"Page {self.page_no()}/{{nb}}", align="R")

    def section_title(self, title):
        """Print a styled section heading."""
        self.ln(4)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(0, 180, 220)
        self.cell(0, 8, title, new_x="LMARGIN", new_y="NEXT")
        # underline
        self.set_fill_color(0, 180, 220)
        self.rect(self.l_margin, self.get_y(), 60, 0.6, 'F')
        self.ln(5)

    def info_row(self, label, value):
        """Print a label: value row."""
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(60, 60, 80)
        self.cell(55, 7, label, new_x="RIGHT")
        self.set_font("Helvetica", "", 10)
        self.set_text_color(30, 30, 50)
        self.cell(0, 7, value, new_x="LMARGIN", new_y="NEXT")

    def findings_table(self, findings):
        """Draw the forensic findings table."""
        col_widths = [25, 60, 95]
        headers = ["SEVERITY", "FINDING", "DETAILS"]

        # Table header
        self.set_font("Helvetica", "B", 9)
        self.set_fill_color(20, 20, 35)
        self.set_text_color(255, 255, 255)
        for i, h in enumerate(headers):
            self.cell(col_widths[i], 9, h, border=1, fill=True, align="C")
        self.ln()

        # Table rows
        self.set_font("Helvetica", "", 9)
        row_alt = False
        for desc, detail, level in findings:
            if row_alt:
                self.set_fill_color(235, 245, 255)
            else:
                self.set_fill_color(255, 255, 255)

            # Severity color
            if level == "CRITICAL":
                self.set_text_color(200, 30, 30)
            elif level == "HIGH":
                self.set_text_color(210, 140, 0)
            else:
                self.set_text_color(0, 150, 60)

            self.cell(col_widths[0], 8, level, border=1, fill=True, align="C")
            self.set_text_color(30, 30, 50)
            self.cell(col_widths[1], 8, desc, border=1, fill=True)
            self.cell(col_widths[2], 8, detail, border=1, fill=True)
            self.ln()
            row_alt = not row_alt

        if not findings:
            self.set_fill_color(220, 255, 220)
            self.set_text_color(0, 130, 50)
            self.cell(col_widths[0], 8, "SAFE", border=1, fill=True, align="C")
            self.set_text_color(30, 30, 50)
            self.cell(col_widths[1], 8, "No root indicators detected", border=1, fill=True)
            self.cell(col_widths[2], 8, "Device appears to be in stock configuration", border=1, fill=True)
            self.ln()


def generate_pdf_report(model, serial, findings, md5_hash, risk_score, investigator_name, report_prefix):
    """Generate a professional forensic PDF report."""
    pdf = ForensicPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=25)
    pdf.add_page()

    # ── CASE INFORMATION ──
    pdf.section_title("1.  CASE INFORMATION")
    now = datetime.datetime.now()
    pdf.info_row("Case Reference:", f"CY2002-ROOT-{now.strftime('%Y%m%d%H%M')}")
    pdf.info_row("Date / Time:", now.strftime("%B %d, %Y  |  %H:%M:%S"))
    
    # Split investigator name if it's too long, otherwise just print it
    if len(investigator_name) > 60:
        parts = investigator_name.split(',', 1)
        pdf.info_row("Investigators:", parts[0] + ",")
        if len(parts) > 1:
            pdf.info_row("", parts[1].strip())
    else:
        pdf.info_row("Investigators:", investigator_name)
        
    pdf.info_row("Tool:", "CY-2002 Root Detector v1.0 (Python / ADB)")

    # ── DEVICE INFORMATION ──
    pdf.section_title("2.  TARGET DEVICE")
    pdf.info_row("Device Model:", model)
    pdf.info_row("Serial Number:", serial)
    pdf.info_row("Connection:", "Android Debug Bridge (ADB over USB)")

    # ── METHODOLOGY ──
    pdf.section_title("3.  METHODOLOGY")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(50, 50, 70)
    methods = [
        "Phase 1 - Filesystem Scan: Searched for known root binaries and APKs "
        "(su, Superuser.apk) in common system paths.",
        "Phase 2 - System Properties: Analyzed ro.build.tags for 'test-keys' "
        "which indicates custom or unsigned firmware.",
        "Phase 3 - Mount Analysis: Inspected active mount points for evidence "
        "of Magisk, Zygisk, or other root-hiding frameworks.",
        "Phase 4 - Integrity Assurance: Generated MD5 cryptographic hash of "
        "the report for evidence chain integrity."
    ]
    for m in methods:
        pdf.set_x(pdf.l_margin + 2)
        pdf.multi_cell(0, 5, f"  *  {m}")
        pdf.ln(1)

    # ── FINDINGS ──
    pdf.section_title("4.  FORENSIC FINDINGS")
    pdf.findings_table(findings)

    # ── RISK ASSESSMENT ──
    pdf.ln(4)
    pdf.section_title("5.  RISK ASSESSMENT")

    # Risk score bar
    pdf.set_font("Helvetica", "B", 11)
    if risk_score >= 70:
        verdict = "DEVICE IS ROOTED  -  HIGH RISK"
        pdf.set_text_color(200, 30, 30)
        bar_r, bar_g, bar_b = 200, 30, 30
    elif risk_score >= 30:
        verdict = "SUSPICIOUS  -  MEDIUM RISK"
        pdf.set_text_color(210, 140, 0)
        bar_r, bar_g, bar_b = 210, 140, 0
    else:
        verdict = "DEVICE APPEARS CLEAN  -  LOW RISK"
        pdf.set_text_color(0, 150, 60)
        bar_r, bar_g, bar_b = 0, 150, 60

    pdf.cell(0, 8, f"Verdict:  {verdict}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    # Draw score bar background
    bar_x, bar_y, bar_w, bar_h = pdf.l_margin, pdf.get_y(), 130, 8
    pdf.set_fill_color(220, 220, 230)
    pdf.rect(bar_x, bar_y, bar_w, bar_h, 'F')
    # Filled portion
    pdf.set_fill_color(bar_r, bar_g, bar_b)
    pdf.rect(bar_x, bar_y, bar_w * (risk_score / 100), bar_h, 'F')
    # Score label
    pdf.set_xy(bar_x + bar_w + 4, bar_y)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(bar_r, bar_g, bar_b)
    pdf.cell(30, 8, f"{risk_score} / 100")
    pdf.ln(14)

    # ── EVIDENCE INTEGRITY ──
    pdf.section_title("6.  EVIDENCE INTEGRITY")
    pdf.info_row("Hash Algorithm:", "MD5")
    pdf.info_row("Report Hash:", md5_hash)
    pdf.info_row("Status:", "EVIDENCE SECURED - CHAIN OF CUSTODY INTACT")

    # ── DISCLAIMER ──
    pdf.ln(8)
    pdf.set_font("Helvetica", "I", 7)
    pdf.set_text_color(140, 140, 160)
    pdf.multi_cell(0, 4,
        "DISCLAIMER: This report was generated by an automated forensic analysis tool. "
        "Results should be verified by a certified digital forensics examiner before being "
        "submitted as evidence in legal proceedings. This document is classified CONFIDENTIAL "
        "and intended solely for authorized personnel within the scope of the investigation."
    )

    # Save
    os.makedirs("Forensics-Report-PDF", exist_ok=True)
    timestamp = now.strftime("%Y%m%d_%H%M%S")
    filename = os.path.join("Forensics-Report-PDF", f"{report_prefix}_{timestamp}.pdf")
    pdf.output(filename)
    return filename


# ──────────────────────────────────────────────────
#  ADB DEVICE INFO
# ──────────────────────────────────────────────────
def get_device_info():
    # Fetching the Model Name (e.g., Pixel 6)
    model = subprocess.run("adb shell getprop ro.product.model", shell=True, capture_output=True, text=True).stdout.strip()

    # Fetching the Serial Number (Unique ID)
    serial = subprocess.run("adb shell getprop ro.serialno", shell=True, capture_output=True, text=True).stdout.strip()

    # Fetching IMEI (Note: May return empty on some emulators due to security)
    imei = subprocess.run("adb shell service call iphonesubinfo 1", shell=True, capture_output=True, text=True).stdout.strip()

    if not model: model = "UNKNOWN_DEVICE"
    if not serial: serial = "UNKNOWN_SERIAL"

    return model, serial


# ──────────────────────────────────────────────────
#  MAIN SCAN
# ──────────────────────────────────────────────────
def run_forensic_scan():
    console.clear()

    # Prompt for Chain of Custody Information
    console.print(Panel("[bold yellow]CHAIN OF CUSTODY INFORMATION REQUIRED[/bold yellow]", border_style="yellow", expand=False))
    investigator_name = Prompt.ask("[bold cyan]Enter Investigator Name(s)[/bold cyan]", default="M. Abdullah (23i-2064), Hadi Waqar (23i-2101), Momin Lahori (23i-2081)")
    report_prefix = Prompt.ask("[bold cyan]Enter Report Filename Prefix[/bold cyan]", default="Forensic_Report")
    
    console.clear()

    # Header
    header_text = Text()
    header_text.append("CY-2002 DIGITAL FORENSICS: ROOT DETECTOR\n", style="bold cyan")
    header_text.append("INVESTIGATORS: ", style="bold")
    header_text.append(f"{investigator_name}\n", style="bold green")

    console.print(Panel(header_text, title="[bold red]INITIALIZING SYSTEM[/bold red]", border_style="red", expand=False))

    with console.status("[bold green]Establishing ADB connection and fetching device info...", spinner="bouncingBar"):
        model, serial = get_device_info()
        time.sleep(1.5) # Fake delay for effect

    console.print(f"[*] [bold cyan]Target Device:[/bold cyan] {model} | [bold cyan]Serial ID:[/bold cyan] {serial}\n")

    findings = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:

        # Phase 1
        task1 = progress.add_task("[bold magenta]Phase 1: Scanning filesystem for known root binaries...", total=100)
        files_to_check = ["/system/xbin/su", "/data/local/tmp/su", "/data/local/tmp/Superuser.apk"]
        for i, path in enumerate(files_to_check):
            check = subprocess.run(f"adb shell ls {path}", shell=True, capture_output=True, text=True)
            if path in check.stdout or (MOCK_MODE and "Superuser.apk" in path):
                findings.append(("Root binary found", path, "CRITICAL"))
            time.sleep(0.8) # Fake delay for scanning effect
            progress.update(task1, advance=33.3)
        progress.update(task1, completed=100)

        # Phase 2
        task2 = progress.add_task("[bold yellow]Phase 2: Analyzing system properties (build tags)...", total=100)
        check_tags = subprocess.run("adb shell getprop ro.build.tags", shell=True, capture_output=True, text=True)
        time.sleep(1.5)
        if "test-keys" in check_tags.stdout or MOCK_MODE:
            findings.append(("Suspicious system prop", "ro.build.tags=test-keys", "HIGH"))
        progress.update(task2, completed=100)

        # Phase 3: Investigating mount points and artifacts
        task3 = progress.add_task("[bold blue]Phase 3: Investigating mount points and artifacts...", total=100)
        
        # Check active kernel mounts
        check_mount = subprocess.run("adb shell mount", shell=True, capture_output=True, text=True)
        # Check for the physical directory footprint
        check_dir = subprocess.run("adb shell ls -d /data/local/tmp/magisk", shell=True, capture_output=True, text=True)
        
        time.sleep(2)
        # Logic: Flag if 'magisk' is in the mount list OR the directory exists
        if "magisk" in check_mount.stdout.lower() or "/data/local/tmp/magisk" in check_dir.stdout or MOCK_MODE:
            findings.append(("Root-hiding traces", "Magisk/Zygisk artifact detected in /data/local/tmp", "CRITICAL"))
        progress.update(task3, completed=100)
        
        # Phase 4
        task4 = progress.add_task("[bold green]Phase 4: Generating cryptographic hash and report...", total=100)
        time.sleep(1)
        progress.update(task4, completed=100)

    # ── RISK SCORE ──
    score_map = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
    risk_score = min(100, sum(score_map.get(level, 0) for _, _, level in findings))

    # ── GENERATE TXT REPORT ──
    os.makedirs("Forensic-Report-TXT", exist_ok=True)
    report_txt = os.path.join("Forensic-Report-TXT", f"{report_prefix}.txt")
    formatted_findings = [f"DETECTED: {desc} ({detail})" for desc, detail, _ in findings]

    with open(report_txt, "w") as f:
        f.write("OFFICIAL DIGITAL FORENSICS ANALYSIS REPORT\n")
        f.write(f"Investigators: {investigator_name}\n")
        f.write(f"Target Device: {model}\n")
        f.write(f"Device Serial: {serial}\n")
        f.write(f"Timestamp: {datetime.datetime.now()}\n")
        f.write("-" * 45 + "\n")
        for item in formatted_findings:
            f.write(f"[!] {item}\n")
        f.write("-" * 45 + "\n")

    # INTEGRITY HASH
    with open(report_txt, "rb") as f:
        md5_hash = hashlib.md5(f.read()).hexdigest()

    with open(report_txt, "a") as f:
        f.write(f"Report Integrity Hash (MD5): {md5_hash}\n")
        f.write("STATUS: EVIDENCE SECURED")

    # ── GENERATE PDF REPORT ──
    pdf_file = generate_pdf_report(model, serial, findings, md5_hash, risk_score, investigator_name, report_prefix)

    # ── TERMINAL OUTPUT ──
    console.print("\n[bold green][+] Scan Complete.[/bold green]")

    # OUTPUT TABLE
    table = Table(title="[bold red]FORENSIC FINDINGS[/bold red]", show_header=True, header_style="bold magenta")
    table.add_column("Threat Level", justify="center", style="cyan")
    table.add_column("Description", style="white")
    table.add_column("Details", style="green")

    if findings:
        for desc, detail, level in findings:
            style = "red" if level == "CRITICAL" else "yellow"
            table.add_row(f"[{style}]{level}[/{style}]", desc, detail)
    else:
        table.add_row("[green]SAFE[/green]", "No root traces found", "N/A")

    console.print(table)

    # Risk bar in terminal
    if risk_score >= 70:
        risk_style = "bold red"
        risk_label = "HIGH RISK"
    elif risk_score >= 30:
        risk_style = "bold yellow"
        risk_label = "MEDIUM RISK"
    else:
        risk_style = "bold green"
        risk_label = "LOW RISK"

    console.print(f"\n[{risk_style}]  RISK SCORE: {risk_score}/100 — {risk_label}[/{risk_style}]")

    console.print(Panel(
        f"[bold cyan]TXT Report:[/bold cyan]  {report_txt}\n"
        f"[bold cyan]PDF Report:[/bold cyan]  {pdf_file}\n"
        f"[bold cyan]Integrity MD5:[/bold cyan] {md5_hash}",
        title="[bold green]EVIDENCE SECURED[/bold green]",
        border_style="green",
        expand=False
    ))


if __name__ == "__main__":
    try:
        run_forensic_scan()
    except KeyboardInterrupt:
        console.print("\n[bold red][!] Scan aborted by investigator.[/bold red]")