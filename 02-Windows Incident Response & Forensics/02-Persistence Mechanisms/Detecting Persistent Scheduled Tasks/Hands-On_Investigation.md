# Case
<div align="center">

**Incident Response Scenario — Corporate Finance VDI Environment**

</div>

<div align="center">

You are a DFIR analyst responding to an incident in a corporate finance environment that uses a VDI platform, where employees access internal servers via preconfigured RDP connections.

</div>

<div align="center">

During a routine security review, IT detected unusual periodic outbound traffic from a critical finance server, **FIN-SRV-01**, initiated by a background process with no identifiable legitimate source. Investigation showed that finance employee **Michael Carter (m.carter)** regularly connects to this server using a saved RDP config on his VDI desktop. There's no sign he intentionally ran anything suspicious, but authentication logs confirm access occurred via his account.

</div>

<div align="center">

**Objective:** As the incident responder, investigate how access was gained, identify any persistence mechanism, analyze how it operates, and assess the impact on the environment.

</div>
<img src="Screenshots/Detecting-Persistent-Scheduled-Tasks7-answer.png" alt="Detecting Persistent Scheduled Tasks" width="800">
Relying on the artifacts extracted and analyzed in the previous sections, here is how to answer the investigation questions:

### Q1: What is the name of the Scheduled Task responsible for the suspicious activity?
*   **Guidance:** Look at the output of **Section 1 (Scheduled Task Enumeration)**. Most tasks are standard Windows or third-party updaters. However, entry `[5]` stands out immediately: it uses `powershell.exe` with evasion flags (`-WindowStyle Hidden -ExecutionPolicy Bypass`) to run a script in a non-standard directory.
*   **Answer:** `Network Diagnostics Monitor`

### Q2: How often does the malicious Scheduled Task execute (in minutes)?
*   **Guidance:** Look at the same entry `[5]` in the **Section 1** output. Check the line starting with `Frequency:`.
*   **Answer:** `45` (It runs every 45 min indefinitely).

### Q3: What is the full path of the persistence script?
*   **Guidance:** Look at the `Arguments:` field for entry `[5]` in **Section 1**. The argument `-File` points directly to the script's location. This is also visible in the `TARGET_DIRS` logic used in Section 2.
*   **Answer:** `C:\ProgramData\Microsoft\Network\netdiag.ps1`

### Q4: What external resource does the script communicate with?
*   **Guidance:** 
    *   First, check the **Section 2 (IOC Extraction)** output. In finding `[5]`, the `ConsoleHost_history.txt` file for `m.carter` reveals the initial download of `agent.ps1` from the external IP `37.55.77.187`.
    *   Next, look at the **Section 3** step where the content of `netdiag.ps1` is dumped. Reviewing the actual script logic inside the PowerShell output reveals the hardcoded Command & Control (C2) URL it pings.
*   **Answer:** `http://37.55.77.187/updates/task.txt`

# Analysis
## 0. Prerequisite
1. Make sure Kape has **"C:\ProgramData\Microsoft\Network"** as target

## 1. Scheduled Task Enumeration and Frequency Analysis


<details>
<summary>Show the code</summary>
<pre><code class="language-python">import re
import xml.etree.ElementTree as ET
from pathlib import Path
&nbsp;
tasks_dir = Path("./Kape_Collection/2026-12-05T170041_KAPE_Result/C/Windows/System32/Tasks")
ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
&nbsp;
DUR_RE = re.compile(
    r"^P(?:(?P&lt;days&gt;\d+)D)?"
    r"(?:T(?:(?P&lt;hours&gt;\d+)H)?(?:(?P&lt;minutes&gt;\d+)M)?"
    r"(?:(?P&lt;seconds&gt;\d+)S)?)?$"
)
&nbsp;
&nbsp;
def iso8601_to_minutes(value):
    """Convert an ISO-8601 duration to minutes. Example: PT5M gives 5.0."""
    if not value:
        return None
    m = DUR_RE.match(value.strip())
    if not m:
        return None
    p = {k: int(v) if v else 0 for k, v in m.groupdict().items()}
    total = p["days"] * 1440 + p["hours"] * 60 + p["minutes"] + p["seconds"] / 60
    return total if total &gt; 0 else None
&nbsp;
&nbsp;
def load_task(path):
    """Parse a task file. Handles UTF-8 and UTF-16 encoded XML."""
    raw = path.read_bytes()
    try:
        return ET.fromstring(raw)
    except ET.ParseError:
        pass
    for enc in ("utf-16", "utf-8-sig"):
        try:
            text = raw.decode(enc)
            text = re.sub(r"^&lt;\?xml[^&gt;]*\?&gt;", "", text.lstrip())
            return ET.fromstring(text)
        except (UnicodeError, ET.ParseError):
            continue
    return None
&nbsp;
&nbsp;
def get_repeat_schedules(root):
    """Return a list of (interval_min, duration_min) for every trigger with a repetition."""
    found = []
    for trig in root.findall(".//t:Triggers/*", ns):
        rep = trig.find("t:Repetition", ns)
        if rep is None:
            continue
        interval_el = rep.find("t:Interval", ns)
        duration_el = rep.find("t:Duration", ns)
        interval = iso8601_to_minutes(interval_el.text if interval_el is not None else None)
        duration = iso8601_to_minutes(duration_el.text if duration_el is not None else None)
        if interval:
            found.append((interval, duration))
    return found
&nbsp;
&nbsp;
def format_freq(schedules):
    if not schedules:
        return "one-shot / non-repeating trigger"
    parts = []
    for interval, duration in schedules:
        text = f"every {interval:g} min"
        text += f" (for {duration:g} min)" if duration else " (indefinitely)"
        parts.append(text)
    return "; ".join(parts)
&nbsp;
&nbsp;
counter = 0
failed = []
&nbsp;
for task_file in tasks_dir.rglob("*"):
    if not task_file.is_file():
        continue
    root = load_task(task_file)
    if root is None:
        failed.append(task_file.name)
        continue
&nbsp;
    execs = root.findall(".//t:Exec", ns)
    if not execs:
        continue
&nbsp;
    counter += 1
    freq = format_freq(get_repeat_schedules(root))
&nbsp;
    print(f"[{counter}] Task: {task_file.name}")
    print(f"  Frequency: {freq}")
    for action in execs:
        cmd = action.find("t:Command", ns)
        args = action.find("t:Arguments", ns)
        print(f"  Command:   {cmd.text if cmd is not None else ''}")
        print(f"  Arguments: {args.text if args is not None else ''}")
    print()
&nbsp;
if failed:
    print(f"Could not parse {len(failed)} file(s):")
    for name in failed:
        print(f"  {name}")
</code></pre>
</details>

<div style="font-family: Consolas, monospace; font-size: 13px; font-weight: bold; margin-bottom: 4px;">Output: </div>
<div style="max-height: 250px; overflow-y: auto; overflow-x: auto; background-color: #f6f8fa; padding: 10px; border: 1px solid #d0d7de; border-radius: 6px;">
<pre style="margin: 0; white-space: pre; font-family: Consolas, monospace; font-size: 13px;">
    [1] Task: OneDrive Startup Task-S-1-5-21-1966530601-3185510712-10604624-500
      Command:   \OneDriveLauncher.exe
      Arguments: /startInstances
      Frequency: one-shot / non-repeating trigger
    [2] Task: Adobe Acrobat Update Task
      Command:   C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\AdobeARM.exe
      Arguments: 
      Frequency: every 210 min (indefinitely)
    [3] Task: OneDrive Per-Machine Standalone Update Task
      Command:   C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe
      Arguments: None
      Frequency: every 1440 min (indefinitely)
    [4] Task: Amazon Ec2 Launch - Instance Initialization
      Command:   C:\Windows\System32\cmd.exe
      Arguments: /C C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -NoLogo -ExecutionPolicy Unrestricted -File "C:\ProgramData\Amazon\EC2-Windows\Launch\Scripts\InitializeInstance.ps1"
      Frequency: one-shot / non-repeating trigger
    [5] Task: Network Diagnostics Monitor
      Command:   powershell.exe
      Arguments: -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\ProgramData\Microsoft\Network\netdiag.ps1
      Frequency: every 45 min (indefinitely)
    [6] Task: OneDrive Reporting Task-S-1-5-21-1966530601-3185510712-10604624-500
      Command:   C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe
      Arguments: /reporting
      Frequency: every 1440 min (indefinitely)
    [7] Task: OneDrive Reporting Task-S-1-5-21-1966530601-3185510712-10604624-1008
      Command:   C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe
      Arguments: /reporting
      Frequency: every 1440 min (indefinitely)
    [8] Task: OneDrive Startup Task-S-1-5-21-1966530601-3185510712-10604624-1008
      Command:   \OneDriveLauncher.exe
      Arguments: /startInstances
      Frequency: one-shot / non-repeating trigger
    [9] Task: GoogleUpdaterTaskSystem150.0.7863.0{EA276B0A-1973-4F5F-86CF-E2CCCA850D2E}
      Command:   "C:\Program Files (x86)\Google\GoogleUpdater\150.0.7863.0\updater.exe"
      Arguments: --wake --system
      Frequency: every 60 min (for 1440 min)
    [10] Task: GoogleUpdaterTaskSystem152.0.7933.0{40708FA5-0AB6-40FD-8048-280FD90B4934}
      Command:   "C:\Program Files (x86)\Google\GoogleUpdater\152.0.7933.0\updater.exe"
      Arguments: --wake --system
      Frequency: every 60 min (for 1440 min)
    [11] Task: Server Initial Configuration Task
      Command:   %windir%\system32\srvinitconfig.exe
      Arguments: /disableconfigtask
      Frequency: one-shot / non-repeating trigger
    [12] Task: Proxy
      Command:   %windir%\system32\rundll32.exe
      Arguments: /d acproxy.dll,PerformAutochkOperations
      Frequency: one-shot / non-repeating trigger
    [13] Task: MNO Metadata Parser
      Command:   %SystemRoot%\System32\MbaeParserTask.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [14] Task: Consolidator
      Command:   %SystemRoot%\System32\wsqmcons.exe
      Arguments: 
      Frequency: every 360 min (indefinitely)
    [15] Task: Account Cleanup
      Command:   %windir%\System32\rundll32.exe
      Arguments: %windir%\System32\Windows.SharedPC.AccountManager.dll,StartMaintenance
      Frequency: one-shot / non-repeating trigger
    [16] Task: Registration
      Command:   %windir%\system32\sc.exe
      Arguments: start pushtoinstall registration
      Frequency: every 28800 min (indefinitely)
    [17] Task: LoginCheck
      Command:   %windir%\system32\sc.exe
      Arguments: start pushtoinstall login
      Frequency: one-shot / non-repeating trigger
    [18] Task: SynchronizeTime
      Command:   %windir%\system32\sc.exe
      Arguments: start w32time task_started
      Frequency: one-shot / non-repeating trigger
    [19] Task: GatherNetworkInfo
      Command:   %windir%\system32\gatherNetworkInfo.vbs
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [20] Task: BfeOnServiceStartTypeChange
      Command:   %windir%\system32\rundll32.exe
      Arguments: bfe.dll,BfeOnServiceStartTypeChange
      Frequency: one-shot / non-repeating trigger
    [21] Task: ScheduledDefrag
      Command:   %windir%\system32\defrag.exe
      Arguments: -c -h -k -g -$
      Frequency: one-shot / non-repeating trigger
    [22] Task: UPnPHostConfig
      Command:   sc.exe
      Arguments: config upnphost start= auto
      Frequency: one-shot / non-repeating trigger
    [23] Task: QueueReporting
      Command:   %windir%\system32\wermgr.exe
      Arguments: -upload
      Frequency: every 30 min (indefinitely)
    [24] Task: License Validation
      Command:   %SystemRoot%\system32\ClipUp.exe
      Arguments: -p -s -o
      Frequency: one-shot / non-repeating trigger
    [25] Task: SilentCleanup
      Command:   %windir%\system32\cleanmgr.exe
      Arguments: /autoclean /d %systemdrive%
      Frequency: one-shot / non-repeating trigger
    [26] Task: WindowsActionDialog
      Command:   %windir%\System32\WindowsActionDialog.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [27] Task: Notifications
      Command:   %windir%\System32\LocationNotificationWindows.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [28] Task: SDN Diagnostics Task
      Command:   %windir%\System32\SDNDiagnosticsTask.exe
      Arguments: 
      Frequency: every 30 min (indefinitely)
    [29] Task: Sysprep Generalize Drivers
      Command:   %SystemRoot%\System32\drvinst.exe
      Arguments: 6
      Frequency: one-shot / non-repeating trigger
    [30] Task: Device
      Command:   %windir%\system32\devicecensus.exe
      Arguments: 
      Frequency: every 1440 min (indefinitely)
    [31] Task: Diagnostics
      Command:   %windir%\system32\disksnapshot.exe
      Arguments: -z
      Frequency: one-shot / non-repeating trigger
    [32] Task: HeadsetButtonPress
      Command:   %windir%\system32\speech_onecore\common\SpeechRuntime.exe
      Arguments: StartedFromTask
      Frequency: one-shot / non-repeating trigger
    [33] Task: SpeechModelDownloadTask
      Command:   %windir%\system32\speech_onecore\common\SpeechModelDownload.exe
      Arguments: 
      Frequency: every 1440 min (indefinitely)
    [34] Task: Storage Tiers Optimization
      Command:   %windir%\system32\defrag.exe
      Arguments: -c -h -g -# -m 8 -i 13500
      Frequency: every 240 min (indefinitely)
    [35] Task: appuriverifierinstall
      Command:   %windir%\system32\AppHostRegistrationVerifier.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [36] Task: appuriverifierdaily
      Command:   %windir%\system32\AppHostRegistrationVerifier.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [37] Task: CleanupTemporaryState
      Command:   %windir%\system32\rundll32.exe
      Arguments: Windows.Storage.ApplicationData.dll,CleanupTemporaryState
      Frequency: one-shot / non-repeating trigger
    [38] Task: DsSvcCleanup
      Command:   %windir%\system32\dstokenclean.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [39] Task: Server Manager Performance Monitor
      Command:   %systemroot%\system32\rundll32.exe
      Arguments: %systemroot%\system32\pla.dll,PlaHost "Server Manager Performance Monitor" "$(Arg0)"
      Frequency: one-shot / non-repeating trigger
    [40] Task: PolicyConverter
      Command:   %windir%\system32\appidpolicyconverter.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [41] Task: VerifiedPublisherCertStoreCheck
      Command:   %windir%\system32\appidcertstorecheck.exe
      Arguments: 
      Frequency: every 1440 min (indefinitely)
    [42] Task: Windows Defender Cache Maintenance
      Command:   C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26030.3011-0\MpCmdRun.exe
      Arguments: -IdleTask -TaskName WdCacheMaintenance
      Frequency: one-shot / non-repeating trigger
    [43] Task: Windows Defender Verification
      Command:   C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26030.3011-0\MpCmdRun.exe
      Arguments: -IdleTask -TaskName WdVerification
      Frequency: one-shot / non-repeating trigger
    [44] Task: Windows Defender Scheduled Scan
      Command:   C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26030.3011-0\MpCmdRun.exe
      Arguments: Scan -ScheduleJob -ScanTrigger 55 -IdleScheduledJob
      Frequency: one-shot / non-repeating trigger
    [45] Task: Windows Defender Cleanup
      Command:   C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26030.3011-0\MpCmdRun.exe
      Arguments: -IdleTask -TaskName WdCleanup
      Frequency: one-shot / non-repeating trigger
    [46] Task: SpaceManagerTask
      Command:   %windir%\system32\spaceman.exe
      Arguments: /Work
      Frequency: one-shot / non-repeating trigger
    [47] Task: SpaceAgentTask
      Command:   %windir%\system32\SpaceAgent.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [48] Task: Configuration
      Command:   %systemroot%\system32\cmd.exe
      Arguments: /d /c %systemroot%\system32\silcollector.cmd configure
      Frequency: one-shot / non-repeating trigger
    [49] Task: Collection
      Command:   %systemroot%\system32\cmd.exe
      Arguments: /d /c %systemroot%\system32\silcollector.cmd publish
      Frequency: every 60 min (indefinitely)
    [50] Task: UninstallDeviceTask
      Command:   BthUdTask.exe
      Arguments: $(Arg0)
      Frequency: one-shot / non-repeating trigger
    [51] Task: LPRemove
      Command:   %windir%\system32\lpremove.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [52] Task: Scheduled Start
      Command:   C:\Windows\system32\sc.exe
      Arguments: start wuauserv
      Frequency: one-shot / non-repeating trigger
    [53] Task: Microsoft Compatibility Appraiser
      Command:   %windir%\system32\compattelrunner.exe
      Arguments: 
      Frequency: every 1440 min (indefinitely)
    [54] Task: ProgramDataUpdater
      Command:   %windir%\system32\compattelrunner.exe
      Arguments: -maintenance
      Frequency: one-shot / non-repeating trigger
    [55] Task: StartupAppTask
      Command:   %windir%\system32\rundll32.exe
      Arguments: Startupscan.dll,SusRunTask
      Frequency: one-shot / non-repeating trigger
    [56] Task: SynchronizeTimeZone
      Command:   %windir%\system32\tzsync.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [57] Task: ServerManager
      Command:   %windir%\system32\ServerManagerLauncher.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [58] Task: CleanupOldPerfLogs
      Command:   %systemroot%\system32\cscript.exe
      Arguments: /B /nologo %systemroot%\system32\calluxxprovider.vbs $(Arg0) $(Arg1) $(Arg2)
      Frequency: one-shot / non-repeating trigger
    [59] Task: UpdateLibrary
      Command:   "%ProgramFiles%\Windows Media Player\wmpnscfg.exe"
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [60] Task: DXGIAdapterCache
      Command:   %windir%\system32\dxgiadaptercache.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [61] Task: Schedule Scan Static Task
      Command:   %systemroot%\system32\usoclient.exe
      Arguments: StartScan
      Frequency: one-shot / non-repeating trigger
    [62] Task: Backup Scan
      Command:   %systemroot%\system32\usoclient.exe
      Arguments: StartScan
      Frequency: one-shot / non-repeating trigger
    [63] Task: Reboot
      Command:   %systemroot%\system32\MusNotification.exe
      Arguments: RebootDialog
      Frequency: one-shot / non-repeating trigger
    [64] Task: Maintenance Install
      Command:   %systemroot%\system32\usoclient.exe
      Arguments: StartInstall
      Frequency: one-shot / non-repeating trigger
    [65] Task: Schedule Scan
      Command:   %systemroot%\system32\usoclient.exe
      Arguments: StartScan
      Frequency: every 1320 min (indefinitely)
    [66] Task: USO_UxBroker
      Command:   %systemroot%\system32\MusNotification.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [67] Task: SyspartRepair
      Command:   %windir%\system32\bcdboot.exe
      Arguments: %windir% /sysrepair
      Frequency: one-shot / non-repeating trigger
    [68] Task: Microsoft-Windows-DiskDiagnosticDataCollector
      Command:   %windir%\system32\rundll32.exe
      Arguments: dfdts.dll,DfdGetDefaultPolicyAndSMART
      Frequency: one-shot / non-repeating trigger
    [69] Task: Microsoft-Windows-DiskDiagnosticResolver
      Command:   %windir%\system32\DFDWiz.exe
      Arguments: 
      Frequency: one-shot / non-repeating trigger
    [70] Task: Automatic-Device-Join
      Command:   %SystemRoot%\System32\dsregcmd.exe
      Arguments: $(Arg0) $(Arg1) $(Arg2)
      Frequency: every 60 min (for 1440 min)
    [71] Task: Recovery-Check
      Command:   %SystemRoot%\System32\dsregcmd.exe
      Arguments: /checkrecovery
      Frequency: one-shot / non-repeating trigger
    [72] Task: Pre-staged app cleanup
      Command:   %windir%\system32\rundll32.exe
      Arguments: %windir%\system32\AppxDeploymentClient.dll,AppxPreStageCleanupRunTask
      Frequency: one-shot / non-repeating trigger
    [73] Task: RemoteFXvGPUDisableTask
      Command:   %windir%\System32\RemoteFXvGPUDisablement.exe
      Arguments: Disable
      Frequency: one-shot / non-repeating trigger
    [74] Task: RemoteFXWarningTask
      Command:   %windir%\System32\RemoteFXvGPUDisablement.exe
      Arguments: Warning
      Frequency: one-shot / non-repeating trigger
</pre>
</div>

## 2. IOC Extraction from KAPE Collection

<details>
<summary>Show the code</summary>
<pre><code class="language-python">#!/usr/bin/env python3
"""
Network & Script IOC Extractor.
Uses a single dictionary database containing 3 flat regex filters.
"""
&nbsp;
import re
import ipaddress
from pathlib import Path
&nbsp;
# ------------------------------------------------------------------
# CONFIG & PATHS
# ------------------------------------------------------------------
BASE = Path("./Kape_Collection/2026-12-05T170041_KAPE_Result")
C_DRIVE = BASE / "C"
&nbsp;
TARGET_DIRS = [
    C_DRIVE / "ProgramData",
    C_DRIVE / "Users",
    C_DRIVE / "Windows" / "Temp"
]
&nbsp;
# Gate: file extensions we're allowed to read (single source of truth)
TARGET_EXTS = {".ps1", ".bat", ".cmd", ".vbs", ".txt", ".xml", ".config", ".py"}
&nbsp;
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
&nbsp;
# ------------------------------------------------------------------
# FILTER DATABASE (1 Dict, 3 Regexes)
# ------------------------------------------------------------------
FILTERS = {
    "URL": re.compile(r'https?://[^\s"\'`&lt;&gt;]+', re.I),
    "EXTERNAL_IP": re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
    "SCRIPT_ARTIFACT": re.compile(
        rf'\b[\w\-]+\.(?:{"|".join(ext.lstrip(".") for ext in TARGET_EXTS)})\b',
        re.I,
    ),
}
&nbsp;
# ------------------------------------------------------------------
# SCANNING LOGIC
# ------------------------------------------------------------------
print("Scanning for network and script IOCs using Database Filters...\n")
findings = []
&nbsp;
for folder in TARGET_DIRS:
    if not folder.exists():
        continue
&nbsp;
    for file_path in folder.rglob("*"):
        # Only read files that match our extensions to avoid binary errors
        if not (file_path.is_file() and file_path.suffix.lower() in TARGET_EXTS):
            continue
&nbsp;
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            file_matches = {}
&nbsp;
            # Iterate through the dictionary (filter_name, regex)
            for filter_name, pattern in FILTERS.items():
                matches = pattern.findall(content)
&nbsp;
                # Apply validation strictly for the EXTERNAL_IP filter
                if filter_name == "EXTERNAL_IP":
                    matches = [m for m in matches if is_external_ip(m)]
&nbsp;
                if matches:
                    file_matches[filter_name] = set(matches)
&nbsp;
            if file_matches:
                findings.append({
                    "file": str(file_path),
                    "matches": file_matches,
                })
        except Exception:
            pass
&nbsp;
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
</code></pre>
</details>

<div style="font-family: Consolas, monospace; font-size: 13px; font-weight: bold; margin-bottom: 4px;">Output: </div>
<div style="max-height: 250px; overflow-y: auto; overflow-x: auto; background-color: #f6f8fa; padding: 10px; border: 1px solid #d0d7de; border-radius: 6px;">
<pre style="margin: 0; white-space: pre; font-family: Consolas, monospace; font-size: 13px;">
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
</pre>
</div>

## 3. IOC Extraction from KAPE Collection


```powershell
# Enumerate scheduled tasks and flag any that reference netdiag.ps1 or agent.ps1.
$targetScripts = @('netdiag.ps1', 'agent.ps1')
$suspiciousTasks = Get-ScheduledTask | Where-Object {
    $_.Actions.Execute -match ($targetScripts -join '|') -or
    $_.Actions.Arguments -match ($targetScripts -join '|')
}

# Print matched tasks with their execution details.
$suspiciousTasks | Select-Object TaskName, TaskPath, @{Name='Execute';E={$_.Actions.Execute}}, @{Name='Arguments';E={$_.Actions.Arguments}} | Format-List

# Dump the contents of netdiag.ps1 to inspect its logic.
Get-Content "C:\ProgramData\Microsoft\Network\netdiag.ps1"
```

<img src="Screenshots/Detecting-Persistent-Scheduled-Tasks7.png" alt="Detecting Persistent Scheduled Tasks" width="800">
