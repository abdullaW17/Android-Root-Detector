# CY-2002 DIGITAL FORENSICS: ROOT DETECTOR 🔎📱

![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
![Status](https://img.shields.io/badge/status-active-success)

## 1. Tool Overview 
The **CY-2002 Root Detector** is a specialized Python-based Digital Forensics utility designed to actively scan Android devices acting over an Android Debug Bridge (ADB) connection. Wrapped in a sleek, modern Graphical User Interface (GUI) using CustomTkinter, it aims to determine if a target device has been rooted or contains traces of root-hiding mechanisms.

The tool performs **4 Distinct Forensic Phases**:
* **Phase 1 (Filesystem Scan)**: Scans for known superuser binaries (e.g. `su`) and root management applications (e.g. `Superuser.apk`).
* **Phase 2 (System Properties)**: Analyzes `ro.build.tags` to identify if the device has unsafe modified firmware (`test-keys`).
* **Phase 3 (Mount Point Analysis)**: Investigates hidden mount points targeting frameworks specifically meant to evade standard detection, like Magisk or Zygisk.
* **Phase 4 (Chain of Custody)**: Compiles the identified IOCs (Indicators of Compromise) securely via an MD5 Integrity Hash and pushes the result into separated `Forensics-Report-TXT` and `Forensics-Report-PDF` directories containing the finalized reports.

---

## 2. Installation Instructions
To successfully deploy the forensics scanner locally, use `git` to clone the code to your desktop or download the source files.

1. Create a workspace directory and navigate into it:
```powershell
mkdir CY2002_RootDetector
cd CY2002_RootDetector
```

2. Download all files directly into the directory (ensuring `main.py` is present). 

---

## 3. Dependencies and Prerequisites
This tool connects to Android Devices seamlessly and outputs a beautiful interface. As such, you must ensure you have the following prerequisites configured.

### System Requirements
* **Python**: `v3.8` or newer must be installed and added to your system `PATH`.
* **ADB Toolkit**: The Android SDK Platform-Tools must be installed, and `adb` must be globally accessible via your system terminal.

### Python Libraries Required
Run the following PIP command to install the required dependencies (used for interface generation, UI styling, and PDF formatting):
```powershell
pip install rich fpdf2 customtkinter
```

---

## 4. Execution Steps
**Step 1:** Enable **USB Debugging** on your target Android Device (Under Developer Options).
**Step 2:** Connect the device to your PC via USB.
**Step 3:** Authenticate/Allow the computer's RSA key fingerprint on the phone's prompt.
**Step 4:** Using your terminal, launch the graphical application:
```powershell
python gui.py
```
**Step 5:** From the sleek GUI Dashboard:
* Provide the `Investigator Name(s)` and `Report Filename Prefix` in the sidebar.
* Click **RUN FORENSIC SCAN**.

Once complete, the GUI terminal will output forensic traces in real-time and automatically secure two formalized reports inside the dynamically generated folders `Forensics-Report-PDF/` and `Forensic-Report-TXT/`.

*(Note: If you have no device to scan at the moment, ensure `MOCK_MODE = True` at the top of `main.py` to seamlessly simulate a mock root demonstration across both the GUI and CLI).*

---

## 5. Platform Compatibility
The core of this Python script relies entirely on `subprocess.run` to orchestrate `adb` connections.

* **Operating System**: Fully compatible with **Windows (10/11)**, **macOS**, and **GNU/Linux**.
* **Target Devices**: Any physical Android device capable of accepting `adb` debug sessions (Android 5.0 through Android 14+). Fully compatible with Virtual Devices, specifically validated against the **Android Studio Pixel 6 Emulator (Android 12 | API Level 31)**.

---

## 6. Troubleshooting 

**Issue: "UNKNOWN_DEVICE | UNKNOWN_SERIAL" or stuck while connecting**
* Ensure your device has *USB Debugging Selected* inside your Phone's Developer Options.
* Open a terminal natively and run `adb devices`. If your device reads `unauthorized`, look at your phone screen; you must accept the pairing prompt.

**Issue: The scanner found nothing when my device belongs to an Emulator**
* Modern emulators, such as the Android Studio Pixel 6 Emulator (specifically images with the Google Play Store bundled), are heavily restricted and not automatically rooted. If scanning a stock Android Studio image, the scan will evaluate as SAFE. To force a positive root detection for your class demonstration, change line 15 in `main.py` to `MOCK_MODE = True`.

**Issue: `ModuleNotFoundError: No module named 'rich'`**
* You skipped the dependency installation. Run `pip install rich fpdf2` before executing the module.

**Issue: PDF file generation failed / misalignment**
* Ensure your report prefix isn't throwing unsafe OS character path errors (no slashes like `my/report`). Avoid leaving the generated PDF document open in Adobe or another browser while the script is running, as it will cause a permission `File in use` overwrite crash.

---

## 7. CLO Alignment & Enhancements (Bonus Rubric)
This project integrates three recommended optional enhancements to strengthen Course Learning Outcome (CLO) alignment and provide a more comprehensive forensic experience:

1. **Automated Report Generation (PDF & TXT)**: The tool uses `fpdf2` to dynamically build and secure formal Forensic Evidence PDFs. As soon as a scan finishes, it calculates final Risk Scores, extracts hardware strings, and auto-generates structured reports mapped to unique timestamps inside the `/Forensics-Report-PDF` and `/Forensic-Report-TXT` directories automatically.
2. **Case Scenario Testing (Mock Architecture)**: We built a fully operational physical footprint and Mount/Zygisk evaluation array for live testing. Additionally, a built-in interactive `MOCK_MODE` override variable has been explicitly designed for restricted Android Studio Emulator scenario tracking, allowing examiners to test both "SAFE" and "COMPROMISED" state permutations efficiently.
3. **Peer Evaluation & Team Contribution**: The tool enforces Digital Forensics 'Chain of Custody' standards by structurally incorporating the peer investigators *(M. Abdullah, Hadi Waqar, Momin Lahori)* directly into the UI prompts and stamping their credentials onto every generated cryptographic hash document and PDF header to showcase equal team contribution.
