# AUL_SecureMessagingResearch
Apple Unified Logs (AUL) Secure Messaging Research

*Forensic Analysis of Secure Messaging App Artifacts in Apple’s Unified Logging System (OSLog)*

This repository accompanies the master’s thesis project:
**Content Optional: Mapping Secure Messenger Behavior from OSLog on iOS**

## **📌 Overview**

Secure messaging platforms increasingly shape modern communications—both legitimate and criminal. However, their privacy-preserving designs frustrate traditional forensic methods. As endpoint acquisition becomes harder and encryption becomes stronger, investigators must uncover alternative behavioral traces available on-device.

Apple Unified Logs (AUL) store millions of granular system-level events. Despite their forensic relevance, AUL remains under-researched due to:

* Its massive volume
* Sparse documentation
* Fragmentation across subsystems
* Behavior varying across apps, iOS versions, and device states

This study examines **Element/Matrix and SimpleX**, capturing all OSLog artifacts produced during controlled user actions (installing, registering, messaging, calling, etc.).

This repository contains:

* Collected log datasets
* Parsing scripts (PowerShell, Python)
* Research notes
* Pattern-matching logic for forensic artifact extraction
* Examples of timeline reconstruction and evidence correlation

---

# **🧪 Experiment Summary**

### **Research Goal**

To determine which user actions from secure messaging apps consistently appear in OSLog, at what granularity, and with what evidentiary value.

### **Core Questions**

1. Do secure messaging apps produce identifiable OSLog artifacts?
2. How consistent are these artifacts across repetitions?
3. Which OSLog subsystems (apsd, SpringBoard, tccd, callservicesd, etc.) reveal user activity indirectly?
4. How does app architecture (federated, peer-to-peer) influence log visibility?

# **📱 Jailbroken Device Log Capture Workflow**

To ensure full OSLog visibility, the test device was jailbroken and configured to allow unrestricted log capture, including debug-level and private subsystems often inaccessible on stock devices.

Below is the exact methodology used to enable reproducible captures.

---

## **1. Enable Developer Mode**

Using Xcode on macOS:

* Connect device → *Developer Mode* → enable
* This allows Console.app to access richer logging streams beyond standard Notice/Default levels

---

## **2. Install Modified Logging Configuration (plist)**

A custom logging configuration `.plist` was added to the appropriate iOS system directory: */Library/Preferences/Logging/com.apple.system.logging.plist*
This configuration forces OSLog to output:

* Debug-level events
* Subsystem- and category-specific logging
* Additional visibility normally suppressed on production builds

*Note: This step requires jailbreak file system access.*

---

## **3. Capture Logs via Console.app (Live Stream Method)**

Because Console.app truncates live streams after ~400k lines, a repeated copy/paste workflow was used.

**Procedure:**

1. Connect device to macOS
2. Open Console.app → Device Log → Start streaming
3. As the live logs scroll, repeatedly:

   * Select all visible log lines
   * Copy
   * Paste into a text file
4. Continue until the entire experiment (installation, account creation, messaging, calling, etc.) is complete.

This results in:

* Fully chronological logs
* Guaranteed coverage before Console overwrites the buffer
* Some duplicates due to overlapping capture windows (removed later)

---

# **🛠 Log Normalization & Preprocessing (Notepad++ Workflow)**

Because OSLog messages often span multiple lines, the raw captures must be normalized into single-line entries before scripting or analysis.

---

## **Step 1 — Collapse Multi-Line Log Entries Into Single Lines**

**Find:**

```regex
(\r?\n)(?!^[a-z]+\t\d{2}:\d{2}:\d{2}\.\d{6}\+\d{4}+\t)
```

**Replace:** *(leave blank)*

Explanation:
This removes any newline **not** followed by the expected log-entry header (e.g., process name + timestamp), rejoining long messages into a single line.

---

## **Step 2 — Replace the Initial Tabs With a Separator Character**

Used to create clean, unambiguous field delimiters.

**Find:**

```regex
^([^\t]*?)\t([^\t]*?)\t([^\t]*?)\t
```

**Replace:**

```
\1¶\2¶\3¶
```

This converts the first three tab-delimited fields into the custom delimiter `¶` used across the project.

---

## **Step 3 — Deduplicate Log Lines**

In Notepad++:
**Edit → Line Operations → Remove Duplicate Lines**

Because all entries were captured chronologically and duplicates appear only from copy/paste overlapping windows, deduping removes redundancy while preserving correct order.

---

# **⚠️ Disclaimer**

This project involves **research use of a jailbroken test device**.
No instructions for jailbreaking or modifying system partitions are provided here.
All work was performed on personally owned hardware, isolated from networks, and intended solely for academic research.

---

# **📧 Contact / Citation**

If referencing this work, please cite the thesis when published.
For questions or collaboration, feel free to open an issue or reach out to me.