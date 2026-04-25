import customtkinter as ctk
from tkinter import messagebox
import threading
import time
import subprocess
import os
import datetime
import hashlib

# Import the existing report generator logic from main
from main import generate_pdf_report, MOCK_MODE

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class RootDetectorApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("CY-2002 DIGITAL FORENSICS | Root Detection Utility")
        self.geometry("950x700")
        
        # Grid layout
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # ── SIDEBAR ──
        self.sidebar_frame = ctk.CTkFrame(self, width=250, corner_radius=0)
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew")
        self.sidebar_frame.grid_rowconfigure(5, weight=1)
        
        self.logo_label = ctk.CTkLabel(self.sidebar_frame, text="CY-2002\nFORENSICS", font=ctk.CTkFont(size=24, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(30, 20))
        
        self.inv_label = ctk.CTkLabel(self.sidebar_frame, text="Investigator Name(s):", font=ctk.CTkFont(weight="bold"))
        self.inv_label.grid(row=1, column=0, padx=20, pady=(10, 0), sticky="w")
        self.inv_entry = ctk.CTkEntry(self.sidebar_frame, placeholder_text="M. Abdullah", width=200)
        self.inv_entry.insert(0, "M. Abdullah, Hadi W, Momin L")
        self.inv_entry.grid(row=2, column=0, padx=20, pady=(5, 10), sticky="ew")

        self.prefix_label = ctk.CTkLabel(self.sidebar_frame, text="Report Prefix:", font=ctk.CTkFont(weight="bold"))
        self.prefix_label.grid(row=3, column=0, padx=20, pady=(10, 0), sticky="w")
        self.prefix_entry = ctk.CTkEntry(self.sidebar_frame, placeholder_text="Forensic_Report", width=200)
        self.prefix_entry.grid(row=4, column=0, padx=20, pady=(5, 10), sticky="ew")
        self.prefix_entry.insert(0, "Forensic_Report")
        
        self.scan_btn = ctk.CTkButton(self.sidebar_frame, text="RUN FORENSIC SCAN", fg_color="#A30000", hover_color="#DB0000", font=ctk.CTkFont(weight="bold"), command=self.start_scan)
        self.scan_btn.grid(row=6, column=0, padx=20, pady=20)
        
        # ── MAIN AREA ──
        self.main_frame = ctk.CTkFrame(self)
        self.main_frame.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
        self.main_frame.grid_rowconfigure(2, weight=1)
        self.main_frame.grid_columnconfigure(0, weight=1)

        # Device Info Dashboard
        self.device_frame = ctk.CTkFrame(self.main_frame, fg_color="#1E1E28")
        self.device_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="ew")
        
        self.device_title = ctk.CTkLabel(self.device_frame, text="Target Device Details", font=ctk.CTkFont(size=18, weight="bold"), text_color="#00C8FF")
        self.device_title.grid(row=0, column=0, sticky="w", padx=15, pady=(10,0))
        
        self.device_lbl = ctk.CTkLabel(self.device_frame, text="Status: ADB Service Idle...", font=ctk.CTkFont(size=14))
        self.device_lbl.grid(row=1, column=0, sticky="w", padx=15, pady=(5,15))

        # Progress Block
        self.progress_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        self.progress_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        
        self.progress_lbl = ctk.CTkLabel(self.progress_frame, text="System Ready", font=ctk.CTkFont(weight="bold"))
        self.progress_lbl.pack(pady=(5, 5), anchor="w")
        
        self.progressbar = ctk.CTkProgressBar(self.progress_frame, progress_color="#00C8FF")
        self.progressbar.pack(fill="x", pady=(0, 5))
        self.progressbar.set(0)

        # Log Terminal
        self.logbox = ctk.CTkTextbox(self.main_frame, state="disabled", font=("Consolas", 13), fg_color="#0A0A0F")
        self.logbox.grid(row=2, column=0, padx=20, pady=(10, 20), sticky="nsew")

    def log(self, message, tag="INFO"):
        self.logbox.configure(state="normal")
        now = datetime.datetime.now().strftime("%H:%M:%S")
        self.logbox.insert("end", f"[{now}] [{tag}] {message}\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")
        
    def start_scan(self):
        self.scan_btn.configure(state="disabled")
        self.logbox.configure(state="normal")
        self.logbox.delete("1.0", "end")
        self.logbox.configure(state="disabled")
        
        self.progressbar.set(0)
        threading.Thread(target=self.scan_process, daemon=True).start()

    def get_device_info(self):
        model = subprocess.run("adb shell getprop ro.product.model", shell=True, capture_output=True, text=True).stdout.strip()
        serial = subprocess.run("adb shell getprop ro.serialno", shell=True, capture_output=True, text=True).stdout.strip()
        if not model: model = "UNKNOWN_DEVICE"
        if not serial: serial = "UNKNOWN_SERIAL"
        return model, serial

    def scan_process(self):
        # 1. Init
        self.progress_lbl.configure(text="Phase 1: Establishing ADB Connection...")
        self.log("Initializing CY-2002 digital forensics suite...", "SYSTEM")
        time.sleep(1)
        model, serial = self.get_device_info()
        self.log(f"Connected to Device: {model} (Serial ID: {serial})", "ADB")
        self.device_lbl.configure(text=f"Model: {model}   |   Serial: {serial}   |   Mode: {'MOCK_MODE' if MOCK_MODE else 'LIVE_SCAN'}")
        self.progressbar.set(0.1)
        
        findings = []

        # 2. Phase 1
        self.log("\nPhase 1: Scanning filesystem for known root binaries...", "SCAN")
        self.progress_lbl.configure(text="Phase 1: Scanning Filesystem")
        files_to_check = ["/system/xbin/su", "/data/local/tmp/su", "/data/local/tmp/Superuser.apk"]
        
        for i, path in enumerate(files_to_check):
            check = subprocess.run(f"adb shell ls {path}", shell=True, capture_output=True, text=True)
            if path in check.stdout or (MOCK_MODE and "Superuser.apk" in path):
                findings.append(("Root binary found", path, "CRITICAL"))
                self.log(f"CRITICAL: Found hostile binary at {path}", "ALERT")
            else:
                self.log(f"Clean: {path} is secure.", "OK")
            time.sleep(0.5)
            self.progressbar.set(0.1 + (0.3 * (i/len(files_to_check))))

        # 3. Phase 2
        self.progressbar.set(0.4)
        self.log("\nPhase 2: Analyzing system properties (build tags)...", "SCAN")
        self.progress_lbl.configure(text="Phase 2: Analyzing System Properties")
        check_tags = subprocess.run("adb shell getprop ro.build.tags", shell=True, capture_output=True, text=True)
        time.sleep(1)
        if "test-keys" in check_tags.stdout or MOCK_MODE:
            findings.append(("Suspicious system prop", "ro.build.tags=test-keys", "HIGH"))
            self.log(f"HIGH: Found unsigned firmware indicator (ro.build.tags=test-keys)", "WARN")
        else:
            self.log(f"Clean: System properties intact.", "OK")
            
        # 4. Phase 3
        self.progressbar.set(0.6)
        self.log("\nPhase 3: Investigating mount points and artifacts...", "SCAN")
        self.progress_lbl.configure(text="Phase 3: Investigating Mount Points")
        
        # Check active kernel mounts
        check_mount = subprocess.run("adb shell mount", shell=True, capture_output=True, text=True)
        # Check for the physical directory footprint
        check_dir = subprocess.run("adb shell ls -d /data/local/tmp/magisk", shell=True, capture_output=True, text=True)
        
        time.sleep(1.5)
        # Logic: Flag if 'magisk' is in the mount list OR the directory exists
        if "magisk" in check_mount.stdout.lower() or "/data/local/tmp/magisk" in check_dir.stdout or MOCK_MODE:
            findings.append(("Root-hiding traces", "Magisk/Zygisk artifact detected in /data/local/tmp", "CRITICAL"))
            self.log("CRITICAL: Evident root-hiding mount operations or artifacts detected.", "ALERT")
        else:
            self.log("Clean: No suspicious mounts or artifacts detected.", "OK")

        self.progressbar.set(0.8)
        self.log("\nPhase 4: Compiling Reports & Finalizing Hashes...", "SYSTEM")
        self.progress_lbl.configure(text="Phase 4: Generating Hash & Reports")
        time.sleep(1)

        # Risk Score
        score_map = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
        risk_score = min(100, sum(score_map.get(level, 0) for _, _, level in findings))
        
        # Generation
        inv_name = self.inv_entry.get().strip() or "Unknown"
        prefix = self.prefix_entry.get().strip() or "Report"
        
        # txt Report
        os.makedirs("Forensic-Report-TXT", exist_ok=True)
        report_txt = os.path.join("Forensic-Report-TXT", f"{prefix}.txt")
        formatted_findings = [f"DETECTED: {desc} ({detail})" for desc, detail, _ in findings]

        with open(report_txt, "w") as f:
            f.write("OFFICIAL DIGITAL FORENSICS ANALYSIS REPORT\n")
            f.write(f"Investigators: {inv_name}\n")
            f.write(f"Target Device: {model}\n")
            f.write(f"Device Serial: {serial}\n")
            f.write(f"Timestamp: {datetime.datetime.now()}\n")
            f.write("-" * 45 + "\n")
            for item in formatted_findings:
                f.write(f"[!] {item}\n")
            if not formatted_findings:
                f.write("[+] SAFE: No root indicators detected\n")
            f.write("-" * 45 + "\n")

        with open(report_txt, "rb") as f:
            md5_hash = hashlib.md5(f.read()).hexdigest()

        with open(report_txt, "a") as f:
            f.write(f"Report Integrity Hash (MD5): {md5_hash}\n")
            f.write("STATUS: EVIDENCE SECURED")

        # pdf report
        try:
            pdf_path = generate_pdf_report(model, serial, findings, md5_hash, risk_score, inv_name, prefix)
            self.log(f"Saved PDF to: {pdf_path}", "FILE")
        except Exception as e:
            self.log(f"Failed to save PDF: {e}", "ERROR")

        self.progressbar.set(1.0)
        self.progress_lbl.configure(text="Scan Complete")
        self.log(f"\n=================================", "FINAL")
        self.log(f"       SCAN COMPELETED          ", "FINAL")
        self.log(f"   RISK SCORE: {risk_score}/100 ", "FINAL")
        self.log(f"   MD5: {md5_hash}", "FINAL")
        self.log(f"=================================", "FINAL")
        
        messagebox.showinfo("Evidence Secured", f"Scan Completed!\n\nRisk Score: {risk_score}/100\nPDF and TXT Reports have been successfully generated.")
        self.scan_btn.configure(state="normal")

if __name__ == "__main__":
    app = RootDetectorApp()
    app.mainloop()
