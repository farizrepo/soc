## 2. IOC Extraction from KAPE Collection

<details>
<summary>Show the code</summary>

```python
#!/usr/bin/env python3
"""
Network & Script IOC Extractor.
Uses a single dictionary database containing 3 flat regex filters.
"""

import re
import ipaddress
from pathlib import Path

# ------------------------------------------------------------------
# CONFIG & PATHS
# ------------------------------------------------------------------
BASE = Path("./Kape_Collection/2026-12-05T170041_KAPE_Result")
C_DRIVE = BASE / "C"

TARGET_DIRS = [
    C_DRIVE / "ProgramData",
    C_DRIVE / "Users",
    C_DRIVE / "Windows" / "Temp"
]

# Gate: file extensions we're allowed to read (single source of truth)
TARGET_EXTS = {".ps1", ".bat", ".cmd", ".vbs", ".txt", ".xml", ".config", ".py"}

# ------------------------------------------------------------------
# VALIDATION HELPER
# ------------------------------------------------------------------
def is_external_ip(ip_str):
    """Returns True if the IP is a public (external) address."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except ValueError:
        return False

# ------------------------------------------------------------------
# FILTER DATABASE (1 Dict, 3 Regexes)
# ------------------------------------------------------------------
FILTERS = {
    "URL": re.compile(r'https?://[^\s"\'`<>]+', re.I),
    "EXTERNAL_IP": re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
    "SCRIPT_ARTIFACT": re.compile(
        rf'\b[\w\-]+\.(?:{"|".join(ext.lstrip(".") for ext in TARGET_EXTS)})\b',
        re.I,
    ),
}

# ------------------------------------------------------------------
# SCANNING LOGIC
# ------------------------------------------------------------------
print("Scanning for network and script IOCs using Database Filters...\n")
findings = []

for folder in TARGET_DIRS:
    if not folder.exists():
        continue

    for file_path in folder.rglob("*"):
        # Only read files that match our extensions to avoid binary errors
        if not (file_path.is_file() and file_path.suffix.lower() in TARGET_EXTS):
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            file_matches = {}

            # Iterate through the dictionary (filter_name, regex)
            for filter_name, pattern in FILTERS.items():
                matches = pattern.findall(content)

                # Apply validation strictly for the EXTERNAL_IP filter
                if filter_name == "EXTERNAL_IP":
                    matches = [m for m in matches if is_external_ip(m)]

                if matches:
                    file_matches[filter_name] = set(matches)

            if file_matches:
                findings.append({
                    "file": str(file_path),
                    "matches": file_matches,
                })
        except Exception:
            pass

# ------------------------------------------------------------------
# OUTPUT RESULTS
# ------------------------------------------------------------------
if not findings:
    print("[!] No IOCs found.")
else:
    for n, f in enumerate(findings, start=1):
        print(f"[{n}] FILE: {f['file']}")
        for filter_name, matches in f["matches"].items():
            print(f"  [{filter_name}]: {', '.join(matches)}")
        print("-" * 60)
```

</details>

**Output:**

```text
Scanning for network and script IOCs using Database Filters...

[1] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [SCRIPT_ARTIFACT]: Kansa.ps1, kansa.ps1
------------------------------------------------------------
[2] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[3] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/IECompatData/iecompatdata.xml
  [URL]: http://microsoft.com/IE/IECompatData, http://www.bing.com/bingbot.htm), http://www.w3.org/2001/XMLSchema-instance
------------------------------------------------------------
[4] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/Tiles/pin-314712940/msapplication.xml
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[5] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [URL]: http://network-monitor.soft/updates/agent.ps1, http://37.55.77.187/updates/agent.ps1, http://network-monitoring.soft/updates/agent.ps1
  [EXTERNAL_IP]: 37.55.77.187
  [SCRIPT_ARTIFACT]: netdiag.ps1, agent.ps1
------------------------------------------------------------
[6] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[1] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [SCRIPT_ARTIFACT]: Kansa.ps1, kansa.ps1
------------------------------------------------------------
[2] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[3] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/IECompatData/iecompatdata.xml
  [URL]: http://microsoft.com/IE/IECompatData, http://www.bing.com/bingbot.htm), http://www.w3.org/2001/XMLSchema-instance
------------------------------------------------------------
[4] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/Tiles/pin-314712940/msapplication.xml
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[5] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [URL]: http://network-monitor.soft/updates/agent.ps1, http://37.55.77.187/updates/agent.ps1, http://network-monitoring.soft/updates/agent.ps1
  [EXTERNAL_IP]: 37.55.77.187
  [SCRIPT_ARTIFACT]: netdiag.ps1, agent.ps1
------------------------------------------------------------
[6] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[1] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [SCRIPT_ARTIFACT]: Kansa.ps1, kansa.ps1
------------------------------------------------------------
[2] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[3] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/IECompatData/iecompatdata.xml
  [URL]: http://microsoft.com/IE/IECompatData, http://www.bing.com/bingbot.htm), http://www.w3.org/2001/XMLSchema-instance
------------------------------------------------------------
[4] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/Tiles/pin-314712940/msapplication.xml
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[5] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [URL]: http://network-monitor.soft/updates/agent.ps1, http://37.55.77.187/updates/agent.ps1, http://network-monitoring.soft/updates/agent.ps1
  [EXTERNAL_IP]: 37.55.77.187
  [SCRIPT_ARTIFACT]: netdiag.ps1, agent.ps1
------------------------------------------------------------
[6] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[1] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [SCRIPT_ARTIFACT]: Kansa.ps1, kansa.ps1
------------------------------------------------------------
[2] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[3] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/IECompatData/iecompatdata.xml
  [URL]: http://microsoft.com/IE/IECompatData, http://www.bing.com/bingbot.htm), http://www.w3.org/2001/XMLSchema-instance
------------------------------------------------------------
[4] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/Tiles/pin-314712940/msapplication.xml
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[5] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [URL]: http://network-monitor.soft/updates/agent.ps1, http://37.55.77.187/updates/agent.ps1, http://network-monitoring.soft/updates/agent.ps1
  [EXTERNAL_IP]: 37.55.77.187
  [SCRIPT_ARTIFACT]: netdiag.ps1, agent.ps1
------------------------------------------------------------
[6] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[1] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [SCRIPT_ARTIFACT]: Kansa.ps1, kansa.ps1
------------------------------------------------------------
[2] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[3] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/IECompatData/iecompatdata.xml
  [URL]: http://microsoft.com/IE/IECompatData, http://www.bing.com/bingbot.htm), http://www.w3.org/2001/XMLSchema-instance
------------------------------------------------------------
[4] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/Administrator/AppData/Local/Microsoft/Internet Explorer/Tiles/pin-314712940/msapplication.xml
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
[5] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/ConsoleHost_history.txt
  [URL]: http://network-monitor.soft/updates/agent.ps1, http://37.55.77.187/updates/agent.ps1, http://network-monitoring.soft/updates/agent.ps1
  [EXTERNAL_IP]: 37.55.77.187
  [SCRIPT_ARTIFACT]: netdiag.ps1, agent.ps1
------------------------------------------------------------
[6] FILE: Kape_Collection/2026-12-05T170041_KAPE_Result/C/Users/m.carter/AppData/Local/Microsoft/Internet Explorer/brndlog.txt
  [URL]: http://go.microsoft.com/fwlink/p/?LinkId=255142
------------------------------------------------------------
```
