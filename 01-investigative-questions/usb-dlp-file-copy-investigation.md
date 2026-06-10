# USB DLP File Copy Investigation Reference

## Objective

Investigate a Purview DLP alert where the USB blocking policy generated a `ViolatingAction` of:

```text
File Copied to removable USB device
```

The goal is to confirm the user, device, file, removable media context, file movement activity, and surrounding timeline. This page is designed for investigative analysis only.

---

## Required Inputs

| Input                                  | Placeholder                           |
| -------------------------------------- | ------------------------------------- |
| User email                             | `<USER_EMAIL>`                        |
| Device name                            | `<DEVICE_NAME>`                       |
| Alert time UTC                         | `<ALERT_TIME_UTC>`                    |
| DLP alert ID                           | `<DLP_ALERT_ID>`                      |
| DLP policy name                        | `<DLP_POLICY_NAME>`                   |
| Violating action                       | `File Copied to removable USB device` |
| File name, if provided                 | `<TARGET_FILE_NAME>`                  |
| File path, if provided                 | `<TARGET_FILE_PATH>`                  |
| Sensitive info type, if provided       | `<SENSITIVE_INFO_TYPE>`               |
| USB/removable device name, if provided | `<USB_DEVICE_NAME>`                   |

---

## Standard Time Windows

| Window                             | Use                                                                    |
| ---------------------------------- | ---------------------------------------------------------------------- |
| Alert - 2 hours to Alert + 1 hour  | USB mount, file copy, file access, staging activity                    |
| Alert - 24 hours to Alert + 1 hour | Prior access to sensitive file, staging, compression, archive creation |
| Alert - 8 hours to Alert + 2 hours | User/device logon context                                              |
| Alert - 7 days to Alert time       | Pattern review for repeat USB activity or repeated DLP hits            |

---

## Investigation Questions

| Question                                                            | Primary Sources                                    | Supporting Sources                                     |
| ------------------------------------------------------------------- | -------------------------------------------------- | ------------------------------------------------------ |
| Did a USB/removable device mount?                                   | `DeviceEvents`, Device Control events              | Windows Event Logs, registry hives                     |
| Was the file copied to removable media?                             | DLP alert evidence, `DeviceFileEvents`             | Live Response artifacts, Recent files, LNK, Jump Lists |
| Which file was involved?                                            | DLP alert details, `DeviceFileEvents`              | Purview evidence, file metadata                        |
| Which user/device was involved?                                     | DLP alert, `DeviceLogonEvents`, `DeviceFileEvents` | `DeviceInfo`, user hives                               |
| Was this a single file or broader staging/copy behavior?            | `DeviceFileEvents`, `DeviceProcessEvents`          | ShellBags, LNK, Jump Lists                             |
| Was the file opened/accessed before copy?                           | `DeviceFileEvents`, LNK, Jump Lists                | RecentDocs, Office artifacts                           |
| Was the file compressed or renamed before copy?                     | `DeviceFileEvents`, `DeviceProcessEvents`          | Prefetch, Recent files                                 |
| Was the USB device identifiable?                                    | `DeviceEvents`, registry hives, Event Logs         | `SYSTEM` hive, USBSTOR, MountedDevices                 |
| Did the blocking policy prevent transfer or only generate an alert? | DLP alert details, file events                     | Purview activity details                               |

---

## KQL Variable Block

Use this variable block at the top of reusable queries.

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
let TargetFileName = "filename.ext";
let DlpAlertId = "DLP-ALERT-ID";
```

---

# Quick Check 1: USB / Removable Media Events Around Alert

## Purpose

Identify USB or removable media activity on the target device around the DLP alert time.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
DeviceEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where ActionType has_any ("Usb", "Removable", "Drive", "Storage", "Mounted", "Mount")
    or AdditionalFields has_any ("Usb", "USB", "Removable", "removable", "Drive", "Storage")
| project
    Timestamp,
    DeviceName,
    ActionType,
    AccountUpn,
    InitiatingProcessAccountUpn,
    FileName,
    FolderPath,
    RemoteUrl,
    AdditionalFields,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                                           | Possible Meaning                                                             |
| --------------------------------------------------- | ---------------------------------------------------------------------------- |
| `UsbDriveMounted` or similar mount event            | USB/removable media was connected or mounted                                 |
| Removable storage action near DLP alert time        | USB activity is temporally aligned to DLP event                              |
| Device event includes serial/vendor/product details | USB device may be identifiable                                               |
| No USB event found                                  | Check DLP evidence, Windows Event Logs, registry hives, and retention limits |

---

# Quick Check 2: File Events for Target File

## Purpose

Find file activity for the file named in the DLP alert.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
let TargetFileName = "filename.ext";
DeviceFileEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where FileName =~ TargetFileName or FolderPath has TargetFileName
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    SHA1,
    SHA256,
    MD5,
    PreviousFolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountUpn,
    RequestAccountName,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                                                                                 | Possible Meaning                                    |
| ----------------------------------------------------------------------------------------- | --------------------------------------------------- |
| File created on removable drive path                                                      | File may have been copied to USB                    |
| File modified or created shortly before DLP alert                                         | Copy/staging activity likely occurred               |
| Same file appears in local path and removable path                                        | Source-to-destination movement may be reconstructed |
| Hash matches between local and removable version                                          | Stronger file identity correlation                  |
| Initiating process is `explorer.exe`                                                      | User-driven copy action likely                      |
| Initiating process is `robocopy.exe`, `xcopy.exe`, `cmd.exe`, PowerShell, or archive tool | Scripted or tool-driven transfer may be possible    |

---

# Quick Check 3: Files Written to Likely Removable Drive Paths

## Purpose

Identify files written to non-system drive letters or removable-looking paths near the DLP alert time.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
DeviceFileEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where InitiatingProcessAccountUpn =~ TargetUser or RequestAccountName has TargetUser
| where ActionType has_any ("Created", "Modified", "Copied", "Renamed")
| where FolderPath matches regex @"^[D-Z]:\\"
| where FolderPath !startswith @"C:\"
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    SHA1,
    SHA256,
    MD5,
    PreviousFolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountUpn,
    RequestAccountName,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                                      | Possible Meaning                     |
| ---------------------------------------------- | ------------------------------------ |
| Files written to `D:\`, `E:\`, `F:\`, etc.     | Possible removable media destination |
| Multiple files written in short sequence       | Possible bulk copy                   |
| Folder names mirror source folder names        | Possible drag/drop or folder copy    |
| Office/PDF/CSV files written to removable path | Potential data movement              |
| Archive files written to removable path        | Potential staged exfiltration        |

---

# Quick Check 4: Broader File Activity Around Alert

## Purpose

Identify other files accessed, created, modified, renamed, or copied around the same time.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
DeviceFileEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where InitiatingProcessAccountUpn =~ TargetUser or RequestAccountName has TargetUser
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    SHA1,
    SHA256,
    PreviousFolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountUpn,
    RequestAccountName,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                                      | Possible Meaning                            |
| ---------------------------------------------- | ------------------------------------------- |
| Sensitive file opened then copied              | User may have accessed file before transfer |
| Multiple sensitive files touched               | Larger data movement may be involved        |
| Rename before copy                             | Possible attempt to obscure file identity   |
| File copied from OneDrive/SharePoint sync path | Cloud-synced data may be involved           |
| File copied from Downloads/Desktop/Documents   | User-driven local file movement likely      |

---

# Quick Check 5: Process Context Around Copy Activity

## Purpose

Identify whether the copy was likely user-driven through Explorer or tool/script-driven.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where AccountUpn =~ TargetUser or InitiatingProcessAccountUpn =~ TargetUser
| where FileName in~ (
    "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
    "robocopy.exe", "xcopy.exe", "copy.exe",
    "7z.exe", "7za.exe", "winrar.exe", "rar.exe",
    "powershell_ise.exe"
)
| project
    Timestamp,
    DeviceName,
    AccountUpn,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    InitiatingProcessAccountUpn,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                                 | Possible Meaning                                                   |
| ----------------------------------------- | ------------------------------------------------------------------ |
| `explorer.exe` activity only              | Possible drag/drop or manual copy                                  |
| `robocopy.exe`, `xcopy.exe`, or `cmd.exe` | Possible command-line copy                                         |
| PowerShell with copy commands             | Possible scripted transfer                                         |
| Archive tool before USB write             | Possible staging/compression before transfer                       |
| No suspicious process context             | DLP alert and file events may still be sufficient; check artifacts |

---

# Quick Check 6: Compression or Staging Before USB Copy

## Purpose

Determine whether files were compressed, renamed, or staged before attempted USB transfer.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 24h;
let EndTime = AlertTime + 1h;
DeviceFileEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where InitiatingProcessAccountUpn =~ TargetUser or RequestAccountName has TargetUser
| where FileName endswith_any (".zip", ".7z", ".rar", ".tar", ".gz")
    or FolderPath has_any ("\\Temp\\", "\\Downloads\\", "\\Desktop\\", "\\Documents\\")
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    SHA1,
    SHA256,
    PreviousFolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountUpn,
    RequestAccountName,
    ReportId
| order by Timestamp asc
```

## Review Indicators

| Indicator                               | Possible Meaning                  |
| --------------------------------------- | --------------------------------- |
| Archive created before USB alert        | Possible staging for exfiltration |
| Large archive copied to removable media | Potential bulk data movement      |
| Sensitive file renamed before copy      | Possible concealment              |
| Files staged in Desktop/Downloads/Temp  | User-prepared transfer possible   |

---

# Quick Check 7: User Logon Context

## Purpose

Confirm the target user had a session on the device around the alert time.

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

| Indicator                      | Possible Meaning                                       |
| ------------------------------ | ------------------------------------------------------ |
| Interactive logon before alert | User session likely active                             |
| Remote interactive logon       | Remote/session attribution needs review                |
| Multiple users logged on       | Need stronger attribution                              |
| No logon event                 | Check telemetry gap, cached session, or alternate logs |

---

# Quick Check 8: Device Identity Context

## Purpose

Confirm device identity and logged-on user information.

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

# Quick Check 9: Repeat USB / Removable Activity Over 7 Days

## Purpose

Determine whether this was isolated or part of repeated USB activity.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 7d;
let EndTime = AlertTime;
DeviceEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where ActionType has_any ("Usb", "Removable", "Drive", "Storage", "Mounted", "Mount")
    or AdditionalFields has_any ("Usb", "USB", "Removable", "removable", "Drive", "Storage")
| project
    Timestamp,
    DeviceName,
    ActionType,
    AccountUpn,
    InitiatingProcessAccountUpn,
    AdditionalFields,
    ReportId
| order by Timestamp asc
```

---

# Quick Check 10: DLP Alert Correlation

## Purpose

If DLP alert data is available in Defender Advanced Hunting, correlate the DLP alert to device, user, file, policy, and evidence fields.

## Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
AlertInfo
| where Timestamp between (StartTime .. EndTime)
| where Title has_any ("DLP", "USB", "removable", "Removable")
| join kind=leftouter (
    AlertEvidence
    | project AlertId, EntityType, EvidenceRole, DeviceName, AccountUpn, FileName, FolderPath, SHA1, SHA256, RemoteUrl, AdditionalFields
) on AlertId
| where AccountUpn =~ TargetUser or DeviceName =~ TargetDevice
| project
    Timestamp,
    AlertId,
    Title,
    Category,
    Severity,
    ServiceSource,
    DetectionSource,
    EntityType,
    EvidenceRole,
    DeviceName,
    AccountUpn,
    FileName,
    FolderPath,
    SHA1,
    SHA256,
    RemoteUrl,
    AdditionalFields
| order by Timestamp asc
```

## Review Indicators

| Indicator                                  | Possible Meaning                                    |
| ------------------------------------------ | --------------------------------------------------- |
| Alert evidence includes file/device/user   | Good anchor for timeline                            |
| File evidence includes path/hash           | Use as pivot into `DeviceFileEvents`                |
| Alert evidence lacks removable destination | Check Purview alert detail and endpoint file events |
| Multiple evidence entities                 | Review each entity separately                       |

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
C:\Users\<USERNAME>\Downloads\
C:\Users\<USERNAME>\Desktop\
C:\Users\<USERNAME>\Documents\
C:\Users\<USERNAME>\AppData\Local\Temp\
C:\Users\<USERNAME>\OneDrive - <ORG_NAME>\
C:\$Recycle.Bin\<USER_SID>\
```

---

## USB / Registry Artifacts

```text
C:\Users\<USERNAME>\NTUSER.DAT
C:\Users\<USERNAME>\AppData\Local\Microsoft\Windows\UsrClass.dat
C:\Windows\System32\config\SYSTEM
C:\Windows\System32\config\SOFTWARE
```

Review areas:

```text
SYSTEM\CurrentControlSet\Enum\USB
SYSTEM\CurrentControlSet\Enum\USBSTOR
SYSTEM\MountedDevices
SOFTWARE\Microsoft\Windows Portable Devices\Devices
NTUSER.DAT user shell activity
UsrClass.dat ShellBags / BagMRU
```

---

## System Event Logs

```text
C:\Windows\System32\winevt\Logs\Security.evtx
C:\Windows\System32\winevt\Logs\System.evtx
C:\Windows\System32\winevt\Logs\Application.evtx
C:\Windows\System32\winevt\Logs\Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx
C:\Windows\System32\winevt\Logs\Microsoft-Windows-Partition%4Diagnostic.evtx
```

---

## Execution / Staging Artifacts

```text
C:\Windows\Prefetch\
C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
C:\Users\<USERNAME>\AppData\Local\Temp\
C:\Users\<USERNAME>\Downloads\
C:\Users\<USERNAME>\Desktop\
C:\Users\<USERNAME>\Documents\
```

---

## Artifact Review Map

| Artifact              | Useful For                                                        |
| --------------------- | ----------------------------------------------------------------- |
| DLP alert details     | Policy, file, user, device, sensitive info type, violating action |
| `DeviceFileEvents`    | File copy, create, modify, rename, source/destination path        |
| `DeviceEvents`        | USB/removable storage events                                      |
| `DeviceProcessEvents` | Explorer/manual copy vs command/script/tool copy                  |
| `DeviceLogonEvents`   | User session attribution                                          |
| `DeviceInfo`          | Device identity and logged-on user context                        |
| `SYSTEM` hive         | USB device history, USBSTOR, MountedDevices                       |
| `SOFTWARE` hive       | Portable device metadata                                          |
| `NTUSER.DAT`          | User-specific recent activity                                     |
| `UsrClass.dat`        | ShellBags/folder navigation                                       |
| LNK files             | File access and target path evidence                              |
| Jump Lists            | Application-specific file access                                  |
| Prefetch              | Program execution evidence                                        |
| Event Logs            | USB insertion, device install, logon/session context              |

---

# Offline Analysis Targets

## Registry Hives

Collect:

```text
C:\Windows\System32\config\SYSTEM
C:\Windows\System32\config\SOFTWARE
C:\Users\<USERNAME>\NTUSER.DAT
C:\Users\<USERNAME>\AppData\Local\Microsoft\Windows\UsrClass.dat
```

Review for:

```text
USBSTOR
MountedDevices
Windows Portable Devices
Volume GUIDs
UserAssist
RecentDocs
TypedPaths
ShellBags / BagMRU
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
Evidence of removable drive browsing
Evidence of destination folder awareness
User profile interaction with folders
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
Original file path
Target file path
Drive/volume metadata
User-specific access evidence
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
Office/PDF/archive tool activity
Evidence of source file access before copy
```

---

## Prefetch

Collect:

```text
C:\Windows\Prefetch\
```

Review for:

```text
EXPLORER.EXE
ROBOCOPY.EXE
XCOPY.EXE
CMD.EXE
POWERSHELL.EXE
7Z.EXE
7ZA.EXE
WINRAR.EXE
RAR.EXE
```

---

# Timeline Format

Use this structure for timeline building:

| Timestamp UTC | Source     | Event     | User           | Device          | Evidence     |
| ------------- | ---------- | --------- | -------------- | --------------- | ------------ |
| `<UTC_TIME>`  | `<SOURCE>` | `<EVENT>` | `<USER_EMAIL>` | `<DEVICE_NAME>` | `<EVIDENCE>` |

Example:

| Timestamp UTC             | Source           | Event                                    | User           | Device          | Evidence           |
| ------------------------- | ---------------- | ---------------------------------------- | -------------- | --------------- | ------------------ |
| `2026-01-01 14:02:11 UTC` | Defender         | USB/removable storage event observed     | `<USER_EMAIL>` | `<DEVICE_NAME>` | `DeviceEvents`     |
| `2026-01-01 14:04:22 UTC` | Defender         | Sensitive file accessed locally          | `<USER_EMAIL>` | `<DEVICE_NAME>` | `DeviceFileEvents` |
| `2026-01-01 14:05:03 UTC` | Defender         | File copied or created on removable path | `<USER_EMAIL>` | `<DEVICE_NAME>` | `DeviceFileEvents` |
| `2026-01-01 14:05:08 UTC` | Purview DLP      | USB blocking policy triggered            | `<USER_EMAIL>` | `<DEVICE_NAME>` | DLP alert          |
| `2026-01-01 14:08:40 UTC` | Windows artifact | Removable destination folder observed    | `<USER_EMAIL>` | `<DEVICE_NAME>` | ShellBags          |

---

# Finding Patterns

## Single File Copy Attempt

| Pattern                                           | Interpretation                   |
| ------------------------------------------------- | -------------------------------- |
| One DLP alert, one file, one removable media path | Isolated file copy attempt       |
| Explorer process context                          | Likely manual user-driven copy   |
| File hash/path align across DLP and Defender      | Strong file identity correlation |

---

## Bulk Copy or Staging

| Pattern                                   | Interpretation                       |
| ----------------------------------------- | ------------------------------------ |
| Multiple files touched before DLP alert   | Broader collection activity possible |
| Archive file created before USB copy      | Possible staging/compression         |
| Many writes to removable drive path       | Possible bulk copy attempt           |
| Folder structure copied to removable path | Possible directory-level copy        |

---

## Policy Blocked Attempt

| Pattern                                                                    | Interpretation                                                                                |
| -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| DLP says blocked and no successful removable destination file event exists | Transfer may have been prevented                                                              |
| DLP alert exists but destination file event also exists                    | Validate whether copy succeeded, partially succeeded, or telemetry represents attempted write |
| Repeated DLP alerts                                                        | User may have retried transfer                                                                |

---

## User Attribution

| Pattern                                              | Interpretation                             |
| ---------------------------------------------------- | ------------------------------------------ |
| User logged into device during alert window          | User session present                       |
| File event initiated under user account              | File operation tied to user context        |
| Explorer or user-launched process initiated activity | Manual user action more likely             |
| LNK/Jump List/ShellBag artifacts align               | User-profile artifacts support interaction |

---

## USB Device Attribution

| Pattern                                          | Interpretation                            |
| ------------------------------------------------ | ----------------------------------------- |
| USB mount event near alert time                  | Removable device likely present           |
| Registry shows USBSTOR/serial metadata           | USB device may be identifiable            |
| MountedDevices maps volume/drive letter          | Drive letter context may be reconstructed |
| ShellBags show removable drive folder navigation | User may have browsed USB destination     |

---

# Minimum Evidence Package

Preserve or export the following when available:

```text
Purview DLP alert details
DLP policy name and violating action
Sensitive information type match details, if available
Target file name and path
Target file hash, if available
DeviceFileEvents for target file
DeviceFileEvents for removable drive paths
DeviceEvents for USB/removable media activity
DeviceProcessEvents for copy/compression/process context
DeviceLogonEvents for user session context
DeviceInfo for device identity
Collected SYSTEM hive
Collected SOFTWARE hive
Collected NTUSER.DAT
Collected UsrClass.dat
Collected LNK files
Collected Jump Lists
Collected Prefetch files
Collected relevant Event Logs
Final UTC timeline
```

---

# Analysis Separation

Keep these categories separate in notes and conclusions:

| Category                 | Meaning                                                       |
| ------------------------ | ------------------------------------------------------------- |
| Alert fact               | What Purview DLP reported                                     |
| User/session attribution | Whether the activity occurred under the user’s session        |
| Device attribution       | Whether the activity occurred on the named corporate endpoint |
| USB presence             | Whether removable media was connected or mounted              |
| File activity            | What file was copied, created, renamed, modified, or staged   |
| Transfer result          | Whether the policy blocked, audited, or allowed the copy      |
| Pattern context          | Whether this was isolated or part of broader activity         |

---

# Notes

* Do not rely on the DLP alert alone.
* Confirm the file, user, device, time, process, and removable media context separately.
* Treat `File Copied to removable USB device` as the investigative anchor, not the final conclusion.
* Use UTC consistently in queries and timelines.
* If the destination path is unclear, pivot from USB events, drive letters, registry artifacts, and file activity.
* If the policy is intended to block copy activity, determine whether evidence supports prevented transfer, attempted transfer, successful transfer, or partial telemetry.
* For legal defensibility, correlate DLP alert evidence with Defender file/process telemetry and user-specific Windows artifacts.
