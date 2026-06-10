# ClickFix Investigation Reference

## Objective

Determine whether suspected ClickFix activity occurred on a corporate Windows endpoint, identify the source path that led to execution, confirm user/device/session attribution, and build a timeline of post-execution activity.

This reference is designed for investigative analysis only. Live Response should be used for artifact discovery and retrieval, not remediation, containment, endpoint modification, script upload, or response actions.

---

## Required Inputs

| Input                         | Placeholder             |
| ----------------------------- | ----------------------- |
| User email                    | `<USER_EMAIL>`          |
| Device name                   | `<DEVICE_NAME>`         |
| Alert time UTC                | `<ALERT_TIME_UTC>`      |
| Defender alert ID             | `<DEFENDER_ALERT_ID>`   |
| SOC hypothesis                | `<SOC_HYPOTHESIS>`      |
| Known URL/domain, if provided | `<KNOWN_URL_OR_DOMAIN>` |
| Known file/hash, if provided  | `<KNOWN_FILE_OR_HASH>`  |

---

## Standard Time Windows

| Window                                | Use                                                                       |
| ------------------------------------- | ------------------------------------------------------------------------- |
| Alert - 2 hours to Alert + 30 minutes | Source browsing, webmail, search, referrer activity                       |
| Alert - 30 minutes to Alert + 4 hours | Execution, payload behavior, Defender detections, post-execution activity |
| Alert - 24 hours to Alert + 1 hour    | Corporate email review, delivered URLs, earlier lure delivery             |
| Alert - 8 hours to Alert + 2 hours    | User/device logon context and session attribution                         |

---

## Investigation Questions

| Question                                        | Primary Sources                                                                      | Supporting Sources                             |
| ----------------------------------------------- | ------------------------------------------------------------------------------------ | ---------------------------------------------- |
| Was this click-only or Ctrl+V style execution?  | `DeviceProcessEvents`, Defender alert evidence                                       | Prefetch, PowerShell logs, Event Logs          |
| What was the source of the attack?              | Zscaler `CommonSecurityLog`, `DeviceNetworkEvents`, `DeviceFileEvents` origin fields | Browser artifacts, URL/referrer fields         |
| Was this from browser search or received email? | `EmailEvents`, `EmailUrlInfo`, Zscaler logs                                          | Device network events, browser history         |
| Can the activity be tied to the user?           | `DeviceLogonEvents`, `DeviceProcessEvents`, Zscaler user/device correlation          | LNK files, Jump Lists, ShellBags, Recent files |
| What happened after successful execution?       | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceEvents`     | Prefetch, Event Logs, registry hives           |
| Laptop or cell phone?                           | Defender device telemetry                                                            | Zscaler source/user/device correlation         |

---

## KQL Variable Block

Use this variable block at the top of reusable queries.

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 4h;
let DefenderAlertId = "ALERT-ID";
```

---

# Quick Check 1: Suspicious Process Execution

## Purpose

Identify command interpreters, script hosts, LOLBins, or suspicious execution patterns around the alert time.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 4h;
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where AccountUpn =~ TargetUser or InitiatingProcessAccountUpn =~ TargetUser
| where FileName in~ (
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe",
    "curl.exe", "certutil.exe", "bitsadmin.exe", "wt.exe", "WindowsTerminal.exe"
)
| project
    Timestamp,
    DeviceName,
    AccountUpn,
    FileName,
    ProcessCommandLine,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    InitiatingProcessCreationTime,
    InitiatingProcessAccountUpn,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                                                                    | Possible Meaning                      |
| ---------------------------------------------------------------------------- | ------------------------------------- |
| `powershell.exe` or `cmd.exe` launched from `explorer.exe`                   | Possible user-launched pasted command |
| Browser process followed by shell/LOLBin execution                           | Possible ClickFix flow                |
| Encoded PowerShell command                                                   | Suspicious post-lure execution        |
| `mshta.exe`, `wscript.exe`, `cscript.exe`, `rundll32.exe`, or `regsvr32.exe` | Possible script/proxy execution       |
| `curl.exe`, `certutil.exe`, or `bitsadmin.exe`                               | Possible payload retrieval            |
| Execution from `Downloads`, `Temp`, `AppData`, or browser cache path         | Possible downloaded or staged payload |

---

# Quick Check 2: Full Process Context Around Alert

## Purpose

Review all process activity for the target user/device near the alert time.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 30m;
let EndTime = AlertTime + 2h;
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where AccountUpn =~ TargetUser or InitiatingProcessAccountUpn =~ TargetUser
| project
    Timestamp,
    DeviceName,
    AccountUpn,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    ReportId
| order by Timestamp asc
```

---

# Quick Check 3: Device Network Activity Before Execution

## Purpose

Identify browser activity, suspicious domains, webmail, redirects, payload retrieval, and outbound connections before and after the suspected ClickFix event.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
DeviceNetworkEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where InitiatingProcessAccountUpn =~ TargetUser or AccountUpn =~ TargetUser
| project
    Timestamp,
    DeviceName,
    InitiatingProcessAccountUpn,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    RemoteUrl,
    RemoteIP,
    RemotePort,
    Protocol,
    ActionType,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                                                       | Possible Meaning                              |
| --------------------------------------------------------------- | --------------------------------------------- |
| Search engine activity before suspicious domain                 | Possible search-result or malvertising source |
| Personal webmail domain before suspicious domain                | Possible personal webmail arrival vector      |
| Corporate webmail or Microsoft 365 URL before suspicious domain | Possible corporate email/source workflow      |
| Browser connection followed by shell execution                  | Possible ClickFix user flow                   |
| Post-execution connection by PowerShell/cmd/LOLBin              | Possible payload retrieval or C2              |

---

# Quick Check 4: File Origin and Download Evidence

## Purpose

Identify downloaded files, origin URLs, referrer URLs, hashes, and file paths associated with the suspected activity.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 4h;
DeviceFileEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where InitiatingProcessAccountUpn =~ TargetUser or RequestAccountName has TargetUser
| where isnotempty(FileOriginUrl)
    or isnotempty(FileOriginReferrerUrl)
    or isnotempty(FileOriginIP)
    or FolderPath has_any ("\\Downloads\\", "\\Temp\\", "\\AppData\\", "\\INetCache\\")
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    SHA1,
    SHA256,
    MD5,
    FileOriginUrl,
    FileOriginReferrerUrl,
    FileOriginIP,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountUpn,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                           | Possible Meaning                                 |
| ----------------------------------- | ------------------------------------------------ |
| `FileOriginUrl` populated           | Possible direct download source                  |
| `FileOriginReferrerUrl` populated   | Possible source/referrer page                    |
| File written to `Downloads`         | User/browser download likely                     |
| File written to `Temp` or `AppData` | Payload staging possible                         |
| File hash present                   | Can be used for pivoting and malware correlation |

---

# Quick Check 5: Zscaler Field Discovery

## Purpose

Identify which Zscaler fields are populated in `CommonSecurityLog` before relying on specific field names.

## Query

```kql
let TargetUser = "user@domain.com";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
CommonSecurityLog
| where TimeGenerated between (StartTime .. EndTime)
| where DeviceVendor =~ "Zscaler"
| where SourceUserName has TargetUser
    or SourceUserID has TargetUser
    or DestinationUserName has TargetUser
    or AdditionalExtensions has TargetUser
| summarize Count=count() by DeviceVendor, DeviceProduct, DeviceEventClassID, Activity
| order by Count desc
```

---

# Quick Check 6: Zscaler Event Review

## Purpose

Review Zscaler web events tied to the user around the alert time.

## Query

```kql
let TargetUser = "user@domain.com";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
CommonSecurityLog
| where TimeGenerated between (StartTime .. EndTime)
| where DeviceVendor =~ "Zscaler"
| where SourceUserName has TargetUser
    or SourceUserID has TargetUser
    or DestinationUserName has TargetUser
    or AdditionalExtensions has TargetUser
| project
    TimeGenerated,
    DeviceVendor,
    DeviceProduct,
    DeviceEventClassID,
    Activity,
    SourceUserName,
    SourceIP,
    DestinationHostName,
    DestinationIP,
    RequestURL,
    Message,
    AdditionalExtensions
| order by TimeGenerated asc
```

## Review Indicators

| Indicator                           | Possible Meaning                                       |
| ----------------------------------- | ------------------------------------------------------ |
| Search engine URL before lure       | Search result or malvertising possible                 |
| Personal webmail URL before lure    | Personal webmail hypothesis remains plausible          |
| Redirect sequence                   | Compromised page, malicious ad, or lure chain possible |
| File download action                | Payload or lure-related download possible              |
| High bytes out/in                   | Possible file transfer or payload retrieval            |
| Category changes or security action | Possible Zscaler detection/blocking context            |

---

# Quick Check 7: Corporate Email Review

## Purpose

Determine whether the user received a corporate email that may have led to the ClickFix lure.

## Query

```kql
let TargetUser = "user@domain.com";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 24h;
let EndTime = AlertTime + 1h;
EmailEvents
| where Timestamp between (StartTime .. EndTime)
| where RecipientEmailAddress =~ TargetUser
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    SenderMailFromAddress,
    Subject,
    ThreatTypes,
    DetectionMethods,
    DeliveryAction,
    NetworkMessageId,
    InternetMessageId
| order by Timestamp desc
```

---

# Quick Check 8: Corporate Email URL Review

## Purpose

Identify URLs delivered to the user through corporate email.

## Query

```kql
let TargetUser = "user@domain.com";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 24h;
let EndTime = AlertTime + 1h;
EmailEvents
| where Timestamp between (StartTime .. EndTime)
| where RecipientEmailAddress =~ TargetUser
| join kind=inner (
    EmailUrlInfo
    | project NetworkMessageId, Url
) on NetworkMessageId
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    Subject,
    Url,
    ThreatTypes,
    DeliveryAction,
    NetworkMessageId
| order by Timestamp desc
```

## Review Indicators

| Indicator                                         | Possible Meaning                                          |
| ------------------------------------------------- | --------------------------------------------------------- |
| Email URL matches Zscaler/browser URL             | Corporate email likely arrival vector                     |
| Email delivered shortly before execution          | Corporate email remains plausible                         |
| No matching URL in corporate email                | Check webmail, search, direct navigation, or other source |
| Safe-looking email redirects to suspicious domain | Redirect chain needs reconstruction                       |

---

# Quick Check 9: Webmail Hypothesis

## Purpose

Identify whether the user accessed personal webmail shortly before the ClickFix lure.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 30m;
DeviceNetworkEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where RemoteUrl has_any (
    "mail.google.com", "outlook.live.com", "hotmail.com", "mail.yahoo.com",
    "proton.me", "protonmail.com", "icloud.com", "aol.com"
)
| project
    Timestamp,
    DeviceName,
    InitiatingProcessAccountUpn,
    InitiatingProcessFileName,
    RemoteUrl,
    RemoteIP,
    ReportId
| order by Timestamp asc
```

## Zscaler Webmail Variant

```kql
let TargetUser = "user@domain.com";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 30m;
CommonSecurityLog
| where TimeGenerated between (StartTime .. EndTime)
| where DeviceVendor =~ "Zscaler"
| where SourceUserName has TargetUser
    or SourceUserID has TargetUser
    or AdditionalExtensions has TargetUser
| where RequestURL has_any (
    "mail.google.com", "outlook.live.com", "hotmail.com", "mail.yahoo.com",
    "proton.me", "protonmail.com", "icloud.com", "aol.com"
)
| project
    TimeGenerated,
    SourceUserName,
    SourceIP,
    DestinationHostName,
    RequestURL,
    Activity,
    Message,
    AdditionalExtensions
| order by TimeGenerated asc
```

---

# Quick Check 10: User Logon Context

## Purpose

Confirm whether the target user had an active logon session on the target device around the alert time.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 8h;
let EndTime = AlertTime + 2h;
DeviceLogonEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where AccountUpn =~ TargetUser
| project
    Timestamp,
    DeviceName,
    AccountUpn,
    ActionType,
    LogonType,
    RemoteIP,
    RemoteDeviceName,
    FailureReason,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                      | Possible Meaning                                                            |
| ------------------------------ | --------------------------------------------------------------------------- |
| Interactive logon before alert | User session likely active                                                  |
| Remote interactive logon       | Remote/session context should be reviewed                                   |
| No user logon near alert       | Check telemetry gaps, cached session, VM/session logs, or alternate account |
| Multiple users on same device  | Attribution requires stronger corroboration                                 |

---

# Quick Check 11: User Process Ownership

## Purpose

Confirm whether the suspicious execution occurred under the target user's account.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 30m;
let EndTime = AlertTime + 30m;
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where AccountUpn =~ TargetUser or InitiatingProcessAccountUpn =~ TargetUser
| project
    Timestamp,
    DeviceName,
    AccountUpn,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountUpn,
    ReportId
| order by Timestamp asc
```

---

# Quick Check 12: Device Identity and Logged-On User Context

## Purpose

Review device identity, logged-on users, public IP, and latest device context.

## Query

```kql
let TargetDevice = "DEVICE-NAME";
DeviceInfo
| where DeviceName =~ TargetDevice
| project
    Timestamp,
    DeviceName,
    DeviceId,
    OSPlatform,
    OSVersion,
    LoggedOnUsers,
    MachineGroup,
    PublicIP,
    ReportId
| order by Timestamp desc
```

---

# Quick Check 13: Post-Execution Timeline

## Purpose

Build a unified process, file, network, and device event timeline after suspected ClickFix execution.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 30m;
let EndTime = AlertTime + 4h;
union isfuzzy=true
(
    DeviceProcessEvents
    | where Timestamp between (StartTime .. EndTime)
    | where DeviceName =~ TargetDevice
    | project
        Timestamp,
        EventType="Process",
        DeviceName,
        Account=AccountUpn,
        ActionType,
        FileName,
        FolderPath,
        CommandLine=ProcessCommandLine,
        InitiatingProcessFileName,
        InitiatingProcessCommandLine,
        RemoteUrl="",
        RemoteIP="",
        SHA1,
        SHA256,
        ReportId
),
(
    DeviceFileEvents
    | where Timestamp between (StartTime .. EndTime)
    | where DeviceName =~ TargetDevice
    | project
        Timestamp,
        EventType="File",
        DeviceName,
        Account=InitiatingProcessAccountUpn,
        ActionType,
        FileName,
        FolderPath,
        CommandLine=InitiatingProcessCommandLine,
        InitiatingProcessFileName,
        InitiatingProcessCommandLine,
        RemoteUrl=FileOriginUrl,
        RemoteIP=tostring(FileOriginIP),
        SHA1,
        SHA256,
        ReportId
),
(
    DeviceNetworkEvents
    | where Timestamp between (StartTime .. EndTime)
    | where DeviceName =~ TargetDevice
    | project
        Timestamp,
        EventType="Network",
        DeviceName,
        Account=InitiatingProcessAccountUpn,
        ActionType,
        FileName=InitiatingProcessFileName,
        FolderPath=InitiatingProcessFolderPath,
        CommandLine=InitiatingProcessCommandLine,
        InitiatingProcessFileName,
        InitiatingProcessCommandLine,
        RemoteUrl,
        RemoteIP,
        SHA1="",
        SHA256="",
        ReportId
),
(
    DeviceEvents
    | where Timestamp between (StartTime .. EndTime)
    | where DeviceName =~ TargetDevice
    | project
        Timestamp,
        EventType="DeviceEvent",
        DeviceName,
        Account=AccountUpn,
        ActionType,
        FileName,
        FolderPath,
        CommandLine=InitiatingProcessCommandLine,
        InitiatingProcessFileName,
        InitiatingProcessCommandLine,
        RemoteUrl,
        RemoteIP="",
        SHA1,
        SHA256,
        ReportId
)
| order by Timestamp asc
```

---

# Quick Check 14: Confirm Windows Endpoint Execution vs Phone Involvement

## Purpose

Separate where the lure may have been received or viewed from where malicious execution occurred.

## Query

```kql
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 30m;
let EndTime = AlertTime + 2h;
union isfuzzy=true
(
    DeviceProcessEvents
    | where Timestamp between (StartTime .. EndTime)
    | where DeviceName =~ TargetDevice
    | project Timestamp, SourceTable="DeviceProcessEvents", DeviceName, ActionType, FileName, ProcessCommandLine, AccountUpn
),
(
    DeviceFileEvents
    | where Timestamp between (StartTime .. EndTime)
    | where DeviceName =~ TargetDevice
    | project Timestamp, SourceTable="DeviceFileEvents", DeviceName, ActionType, FileName, FolderPath, InitiatingProcessAccountUpn
),
(
    DeviceNetworkEvents
    | where Timestamp between (StartTime .. EndTime)
    | where DeviceName =~ TargetDevice
    | project Timestamp, SourceTable="DeviceNetworkEvents", DeviceName, ActionType, InitiatingProcessFileName, RemoteUrl, RemoteIP, InitiatingProcessAccountUpn
)
| order by Timestamp asc
```

## Review Indicators

| Indicator                                           | Interpretation                                                        |
| --------------------------------------------------- | --------------------------------------------------------------------- |
| Defender alert tied to Windows device               | Detection occurred on issued endpoint                                 |
| Process execution on Windows device                 | Payload execution occurred on endpoint                                |
| File creation on Windows device                     | Payload or related artifact touched endpoint disk                     |
| Network event from Windows process                  | Endpoint process communicated externally                              |
| User-specific artifacts under `C:\Users\<USERNAME>` | Activity can be tied to user profile/session                          |
| Lure only visible in webmail/mobile context         | Source may involve phone, but execution still requires endpoint proof |

---

# Artifact Collection Targets

## Live Response Use

Use Live Response only for artifact discovery and retrieval.

Collection-oriented commands:

```text
cd
dir
findfile
fileinfo
getfile
connections
processes
persistence
scheduledtasks
registry
```

Avoid response or modification actions:

```text
run
putfile
remediate
scan
isolate
release
undo
```

---

## User Profile Artifacts

```text
C:\Users\<USERNAME>\NTUSER.DAT
C:\Users\<USERNAME>\AppData\Local\Microsoft\Windows\UsrClass.dat
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\Recent\
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
C:\Users\<USERNAME>\Downloads\
C:\Users\<USERNAME>\Desktop\
C:\Users\<USERNAME>\Documents\
C:\Users\<USERNAME>\AppData\Local\Temp\
C:\Users\<USERNAME>\AppData\Local\Microsoft\Windows\INetCache\
C:\Users\<USERNAME>\OneDrive - <ORG_NAME>\
C:\$Recycle.Bin\<USER_SID>\
```

---

## Browser Artifacts

```text
C:\Users\<USERNAME>\AppData\Local\Microsoft\Edge\User Data\Default\History
C:\Users\<USERNAME>\AppData\Local\Microsoft\Edge\User Data\Default\Downloads
C:\Users\<USERNAME>\AppData\Local\Microsoft\Edge\User Data\Default\Cache\
C:\Users\<USERNAME>\AppData\Local\Microsoft\Edge\User Data\Default\Network\
C:\Users\<USERNAME>\AppData\Local\Microsoft\Edge\User Data\Default\Sessions\
C:\Users\<USERNAME>\AppData\Local\Microsoft\Edge\User Data\Default\Shortcuts

C:\Users\<USERNAME>\AppData\Local\Google\Chrome\User Data\Default\History
C:\Users\<USERNAME>\AppData\Local\Google\Chrome\User Data\Default\Downloads
C:\Users\<USERNAME>\AppData\Local\Google\Chrome\User Data\Default\Cache\
C:\Users\<USERNAME>\AppData\Local\Google\Chrome\User Data\Default\Network\
C:\Users\<USERNAME>\AppData\Local\Google\Chrome\User Data\Default\Sessions\
C:\Users\<USERNAME>\AppData\Local\Google\Chrome\User Data\Default\Shortcuts
```

---

## System Artifacts

```text
C:\Windows\Prefetch\
C:\Windows\System32\winevt\Logs\Security.evtx
C:\Windows\System32\winevt\Logs\System.evtx
C:\Windows\System32\winevt\Logs\Application.evtx
C:\Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx
C:\Windows\System32\winevt\Logs\Windows PowerShell.evtx
C:\Windows\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx
C:\Windows\System32\config\SYSTEM
C:\Windows\System32\config\SOFTWARE
C:\Windows\System32\config\SAM
C:\Windows\System32\config\SECURITY
C:\Windows\Tasks\
C:\Windows\System32\Tasks\
C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\
```

---

## OneDrive / SharePoint Sync Artifacts

```text
C:\Users\<USERNAME>\OneDrive - <ORG_NAME>\
C:\Users\<USERNAME>\AppData\Local\Microsoft\OneDrive\logs\
C:\Users\<USERNAME>\AppData\Local\Microsoft\OneDrive\settings\
```

---

## Artifact Review Map

| Artifact                   | Useful For                                                                            |
| -------------------------- | ------------------------------------------------------------------------------------- |
| `NTUSER.DAT`               | User-specific registry activity, RecentDocs, UserAssist, TypedPaths                   |
| `UsrClass.dat`             | ShellBags and user shell interaction                                                  |
| LNK files                  | User-specific file access/open evidence                                               |
| Jump Lists                 | Application-specific file interaction                                                 |
| Prefetch                   | Program execution evidence                                                            |
| PowerShell Operational log | PowerShell execution context                                                          |
| Security event log         | Logon/session context, if configured                                                  |
| Browser History            | Local browser source reconstruction, if available                                     |
| Zscaler logs               | Primary web activity reconstruction when browser history is unavailable or incomplete |
| OneDrive logs/settings     | Sync and cloud file interaction context                                               |
| Recycle Bin                | Deleted file evidence and original paths                                              |

---

# Offline Analysis Targets

## Registry Hives

Collect:

```text
C:\Users\<USERNAME>\NTUSER.DAT
C:\Users\<USERNAME>\AppData\Local\Microsoft\Windows\UsrClass.dat
C:\Windows\System32\config\SYSTEM
C:\Windows\System32\config\SOFTWARE
```

Review areas:

```text
RecentDocs
TypedPaths
UserAssist
Run keys
ShellBags / BagMRU
Mounted devices
USBSTOR
Terminal Server Client history
```

---

## ShellBags

Collect:

```text
C:\Users\<USERNAME>\AppData\Local\Microsoft\Windows\UsrClass.dat
C:\Users\<USERNAME>\NTUSER.DAT
```

Use for:

```text
Folder navigation
User profile interaction
Evidence of viewed local, removable, synced, or network folders
```

---

## LNK Files

Collect:

```text
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\Recent\
```

Use for:

```text
File open/access artifacts
Target path
Volume metadata
File timestamps
User-specific interaction
```

---

## Jump Lists

Collect:

```text
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\
```

Use for:

```text
Application-specific file access
Recent file interaction
Opened documents
Browser or Office app usage context
```

---

## Prefetch

Collect:

```text
C:\Windows\Prefetch\
```

Review for:

```text
POWERSHELL.EXE
CMD.EXE
WSCRIPT.EXE
CSCRIPT.EXE
MSHTA.EXE
RUNDLL32.EXE
REGSVR32.EXE
MSIEXEC.EXE
CURL.EXE
CERTUTIL.EXE
BITSADMIN.EXE
WT.EXE
WINDOWSTERMINAL.EXE
CHROME.EXE
MSEDGE.EXE
```

---

## Event Logs

Collect:

```text
C:\Windows\System32\winevt\Logs\Security.evtx
C:\Windows\System32\winevt\Logs\System.evtx
C:\Windows\System32\winevt\Logs\Application.evtx
C:\Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx
C:\Windows\System32\winevt\Logs\Windows PowerShell.evtx
```

Review for:

```text
Logon/logoff context
Process creation, if enabled
PowerShell activity
Scheduled task activity
Service creation
Defender detection/remediation events
```

---

# Timeline Format

Use this structure for timeline building:

| Timestamp UTC | Source     | Event     | User           | Device          | Evidence     |
| ------------- | ---------- | --------- | -------------- | --------------- | ------------ |
| `<UTC_TIME>`  | `<SOURCE>` | `<EVENT>` | `<USER_EMAIL>` | `<DEVICE_NAME>` | `<EVIDENCE>` |

Example:

| Timestamp UTC             | Source   | Event                                        | User           | Device          | Evidence              |
| ------------------------- | -------- | -------------------------------------------- | -------------- | --------------- | --------------------- |
| `2026-01-01 11:42:10 UTC` | Zscaler  | User accessed suspicious page                | `<USER_EMAIL>` | `<DEVICE_NAME>` | `CommonSecurityLog`   |
| `2026-01-01 11:43:02 UTC` | Defender | `powershell.exe` executed under user context | `<USER_EMAIL>` | `<DEVICE_NAME>` | `DeviceProcessEvents` |
| `2026-01-01 11:43:05 UTC` | Defender | Payload file created                         | `<USER_EMAIL>` | `<DEVICE_NAME>` | `DeviceFileEvents`    |
| `2026-01-01 11:43:08 UTC` | Defender | Outbound network connection observed         | `<USER_EMAIL>` | `<DEVICE_NAME>` | `DeviceNetworkEvents` |
| `2026-01-01 11:44:12 UTC` | Defender | Malware detected                             | `<USER_EMAIL>` | `<DEVICE_NAME>` | Defender alert        |

---

# Finding Patterns

## Browser-Only Activity

| Pattern                                                                                                                     | Interpretation                                                                             |
| --------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Zscaler or network events show suspicious page access, but no related process execution, file creation, or payload activity | User may have viewed the lure but not executed the command, or telemetry may be incomplete |

---

## Ctrl+V / User-Launched Execution

| Pattern                                                                                  | Interpretation                                               |
| ---------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| Suspicious shell, script host, or LOLBin execution occurs shortly after browser activity | Possible ClickFix execution                                  |
| Execution occurs under target user account                                               | Activity occurred within the user’s authenticated session    |
| File creation or network activity follows command execution                              | ClickFix execution likely progressed beyond page interaction |

---

## Corporate Email Source

| Pattern                                                    | Interpretation                                  |
| ---------------------------------------------------------- | ----------------------------------------------- |
| `EmailUrlInfo` shows URL delivered to user                 | Corporate email may be source                   |
| Browser/Zscaler shows access to same URL or redirect chain | Corporate email becomes stronger arrival vector |
| Execution follows shortly after URL access                 | Email-to-execution chain may be supported       |

---

## Personal Webmail Source

| Pattern                                                                                     | Interpretation                                                 |
| ------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| Zscaler or network telemetry shows personal webmail access shortly before suspicious domain | Personal webmail remains plausible                             |
| No matching corporate email URL exists                                                      | Personal webmail/search/direct navigation becomes more likely  |
| Exact email content is unavailable                                                          | Treat as hypothesis unless corroborated by additional evidence |

---

## Search or Malvertising Source

| Pattern                                                             | Interpretation                                            |
| ------------------------------------------------------------------- | --------------------------------------------------------- |
| Search engine activity appears immediately before suspicious domain | Search result or malvertising possible                    |
| Legitimate site followed by unexpected redirect                     | Compromised site or malicious ad possible                 |
| No email evidence and no direct known source                        | Use Zscaler/browser/referrer evidence to reconstruct path |

---

## Issued Laptop vs Cell Phone

| Pattern                                                                                          | Interpretation                                                            |
| ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------- |
| Alert, process execution, file creation, and network events are tied to corporate Windows device | Execution occurred on issued endpoint                                     |
| Lure may have been viewed on another device                                                      | Separate arrival vector from execution vector                             |
| User manually entered or pasted command on Windows device                                        | Phone may explain source, but endpoint evidence proves execution location |

---

# Minimum Evidence Package

Preserve or export the following when available:

```text
Defender alert details
DeviceProcessEvents showing suspicious execution
DeviceFileEvents showing file creation/download/origin fields
DeviceNetworkEvents showing browser and post-execution connections
DeviceEvents showing additional Defender/security events
Zscaler CommonSecurityLog web activity
EmailEvents and EmailUrlInfo results
DeviceLogonEvents showing user session context
DeviceInfo showing device identity and logged-on user context
Live Response fileinfo/getfile output for retrieved artifacts
Collected user hives
Collected LNK files
Collected Jump Lists
Collected Prefetch files
Collected relevant Event Logs
Final UTC timeline
```

---

# Analysis Separation

Keep these categories separate in notes and conclusions:

| Category         | Meaning                                            |
| ---------------- | -------------------------------------------------- |
| Arrival vector   | How the user reached the lure                      |
| Execution vector | How the command or payload executed                |
| Payload activity | What occurred after execution                      |
| Attribution      | Which user/device/session performed the activity   |
| Impact           | What changed, executed, connected, or was detected |

Do not collapse these into one conclusion unless each step is supported by evidence.

---

# Notes

* Do not rely on one signal alone.
* Treat user attribution as a convergence of user session, process ownership, device identity, web activity, and user-profile artifacts.
* Treat source attribution separately from endpoint execution.
* Use UTC consistently in queries and timelines.
* Expand time windows when the source path is unclear.
* For pooled or shared Windows VMs, require stronger session attribution before making user-specific conclusions.
