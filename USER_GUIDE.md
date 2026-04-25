# CY-2002 Root Detector: Official User Guide

Welcome to the CY-2002 Digital Forensics Root Detector utility. This guide is built to help investigators interact with the graphical interface, interpret the forensic tracking data, and understand the secure reporting mechanisms.

---

## 1. Quick Start
To launch the digital forensics suite, open a command prompt/terminal inside your `CY2002_RootDetector` folder and run the graphical interface mapping:

```powershell
python gui.py
```
*(If you receive import errors, ensure you've first run `pip install customtkinter rich fpdf2`)*.

---

## 2. Navigating the Suite Dashboard

The GUI is split into two primary segments to ensure smooth investigator workflows:

### A. The Investigator Sidebar (Left Panel)
Before any scan can effectively begin, the Chain of Custody variables must be filled out.
* **Investigator Name(s):** This securely ties the human analysts to the digital execution. Input names separated by commas (e.g. `M. Abdullah, Hadi W, Momin L`). This string gets directly injected into the PDF metadata.
* **Report Prefix:** If scanning an evidence device, you can declare the prefix context. (e.g. `Case_XY999_EvidencePhone_01`).

### B. The Live System Output (Main Panel)
This dark-themed center console houses three critical elements:
1. **Target Device Info:** Once the ADB connection binds to the phone, the exact device tracking Model and Serial ID will populate. It will also tell you if you are in `LIVE_SCAN` or `MOCK_MODE`.
2. **Progress Sequence:** A fast-tracking visual bar plotting out the 4 forensic phases of evaluation.
3. **Log Terminal:** A real-time console that acts as a debug terminal. It will cleanly stamp `[SCAN]`, `[ALERT]`, or `[OK]` based on real-time binary hits.

---

## 3. Running an Evidence Scan

1. Make sure the Android device is plugged securely into the workstation via USB.
2. Under Developer Options on the device, ensure **USB Debugging** is toggled ON.
3. If this is the first time plugging in the device, the phone will issue an RSA Fingerprint Pairing Prompt—**press ALLOW**.
4. In the CY-2002 App Sidebar, click **RUN FORENSIC SCAN**.
5. Wait anywhere between 5 and 15 seconds as the ADB bridge fetches file properties seamlessly via Subprocesses.

---

## 4. Understanding Interpretive Output

At the end of an execution, the system will pause and display a final **Risk Score** ranging from `0/100` to `100/100`. 
The scoring is aggregated by threat severity:
* **CRITICAL (+35 points):** The tool found explicit superuser execution binaries (`su`), or it detected exact root manipulation directory/mount artifacts belonging to `Magisk` or `Zygisk`.
* **HIGH (+20 points):** The tool identified unsafe or modded manufacturer firmwares (like `ro.build.tags` returning `test-keys`).
* **LOW (+5 points):** Anomalies usually found inside generalized emulator footprints.

### Evaluating Reports
Once completed, a pop-up confirmation alert will show, and your workspace will inherit two new directories:
- **`Forensics-Report-PDF/`**: A finalized, styled PDF containing the Case ID grid, a color-coded threat table, the final Verdict visual bar graph, and the Evidence Hash securely pinned at the bottom.
- **`Forensic-Report-TXT/`**: A lightweight plaintext log easily ingestible by other database or forensic frameworks. 

*(Both reports are uniquely bounded by the timestamp of execution and the investigator prefix).*

---

## 5. Simulating For Class Demonstrations (MOCK MODE)

If you are using restrictive phone emulators (e.g., stock Android Studio Pixel 6 images with Google Play restrictions), the utility will naturally and accurately flag the device as **SAFE** because those generic environments are technically not fully natively rooted.

If an academic presentation or class demo requires you to simulate a **HIGH RISK** device flag:
1. Open `main.py` using any code editor.
2. Locate the static configuration variable variable on **line 15**.
3. Toggle it: `MOCK_MODE = True`.
4. Run `gui.py` normally. The backend will override all generic inputs and simulate CRITICAL Magisk and `su` trace recoveries natively into the terminal and the report outputs.
