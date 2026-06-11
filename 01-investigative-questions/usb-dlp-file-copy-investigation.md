# USB DLP File Copy Investigation Reference

## Investigation Objective

Determine whether the user successfully copied the identified file to removable media, based on a Purview DLP alert with the violating action:

```text
File Copied to removable USB device
```

The Purview alert is the starting point only. The investigation should use Defender Advanced Hunting and targeted endpoint artifact collection to determine whether the file copy succeeded, was blocked, or cannot be confirmed.

---

## Required Inputs

| Input                          | Placeholder                           |
| ------------------------------ | ------------------------------------- |
| User email                     | `<USER_EMAIL>`                        |
| Device name                    | `<DEVICE_NAME>`                       |
| Alert time UTC                 | `<ALERT_TIME_UTC>`                    |
| DLP alert ID                   | `<DLP_ALERT_ID>`                      |
| DLP policy name                | `<DLP_POLICY_NAME>`                   |
| Violating action               | `File Copied to removable USB device` |
| File name                      | `<TARGET_FILE_NAME>`                  |
| Source file path, if available | `<SOURCE_FILE_PATH>`                  |
| Target USB path                | `<TARGET_USB_PATH>`                   |
| Sensitive info type            | `<SENSITIVE_INFO_TYPE>`               |

Example target USB path:

```text
D:\<TARGET_FOLDER>\<TARGET_FILE_NAME>
```

---

## Priority 1 — Establish Alert Facts

### Evidence Target

Capture the known facts from the Purview alert.

### Review For

| Field                | Purpose                                                   |
| -------------------- | --------------------------------------------------------- |
| User                 | Confirms account associated with the DLP alert            |
| Device               | Confirms endpoint associated with the DLP alert           |
| File name            | Primary investigation pivot                               |
| Source file path     | Helps identify where the file originated                  |
| Target path          | Helps determine whether removable path activity exists    |
| Violating action     | Confirms the policy-triggering behavior                   |
| Policy action/result | Helps determine whether the action was blocked or allowed |
| Alert time UTC       | Anchors all KQL searches                                  |
| Sensitive info type  | Helps assess data sensitivity                             |

### Notes

The target path is the key detail for this investigation. If the alert shows a `D:\` path, the investigation should focus first on whether Defender telemetry shows the identified file being created, copied, modified, or otherwise written at that destination.

---

## KQL Variable Block

Use this variable block at the top of each query.

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
let TargetFileName = "filename.ext";
let SourceFilePath = @"C:\Users\<USERNAME>\<SOURCE_PATH>\filename.ext";
let TargetUsbPath = @"D:\<TARGET_FOLDER>\filename.ext";
```

---

## Priority 2 — Confirm Activity for the Identified File

### Evidence Target

Find Defender file events for the specific file named in the DLP alert.

### Query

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
    PreviousFolderPath,
    InitiatingProcessFileName,
    InitiatingProcessAccountUpn,
    SHA256
| order by Timestamp asc
```

### Review For

| Finding                                              | Interpretation                                                                                |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| File appears in original/source path                 | Confirms the file existed or was accessed on the endpoint                                     |
| File appears in `D:\` target path                    | Supports that the file reached the removable destination                                      |
| File appears only in source path                     | May indicate attempted copy was blocked before destination write                              |
| Same `SHA256` appears in source and target paths     | Supports same file identity                                                                   |
| `PreviousFolderPath` shows source-to-target movement | Supports move/copy path reconstruction                                                        |
| No Defender file event for target path               | Check whether DLP policy blocked the write before Defender recorded destination file creation |

---

## Priority 3 — Determine Whether the File Reached the USB Target Path

### Evidence Target

Confirm whether the exact DLP target path appears in Defender file telemetry.

### Query

```kql
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
let TargetUsbPath = @"D:\<TARGET_FOLDER>\filename.ext";
DeviceFileEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where FolderPath =~ TargetUsbPath
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    PreviousFolderPath,
    InitiatingProcessFileName,
    InitiatingProcessAccountUpn,
    SHA256
| order by Timestamp asc
```

### Review For

| Finding                                                           | Interpretation                                                             |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `FileCreated`, `FileModified`, or similar write event at `D:\...` | Supports successful or partially successful write to removable path        |
| Target path appears with matching file name and hash              | Supports that the alerted file reached the USB path                        |
| Target path appears only in DLP alert, not Defender file events   | May support blocked attempt, telemetry gap, or DLP-only observation        |
| Target path has different hash than source file                   | Confirm whether file changed, was rewritten, or file identity is uncertain |
| Target path appears multiple times                                | Review for retries or repeated copy attempts                               |

---

## Priority 4 — Confirm User, Device, and Process Context

### Evidence Target

Confirm the file operation occurred on the target device and under the target user's context.

### Query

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
    PreviousFolderPath,
    InitiatingProcessFileName,
    InitiatingProcessAccountUpn,
    RequestAccountName
| order by Timestamp asc
```

### Review For

| Finding                                                                                | Interpretation                                           |
| -------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| `InitiatingProcessAccountUpn` matches target user                                      | File activity is tied to the user's process context      |
| `RequestAccountName` matches target user                                               | File operation is tied to the user's account context     |
| `DeviceName` matches DLP alert device                                                  | Activity occurred on the alerted endpoint                |
| `InitiatingProcessFileName` is `explorer.exe`                                          | Manual user-driven copy is plausible                     |
| `InitiatingProcessFileName` is `cmd.exe`, `powershell.exe`, `robocopy.exe`, or similar | Command/tool-driven copy is plausible                    |
| Account does not match target user                                                     | Review whether another user/session/process was involved |

---

## Priority 5 — Identify the Copy Method

### Evidence Target

Determine whether the file copy appears manual through Explorer or tool/command-driven.

### Query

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
| where FileName in~ (
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "robocopy.exe",
    "xcopy.exe"
)
| project
    Timestamp,
    DeviceName,
    AccountUpn,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp asc
```

### Review For

| Finding                                  | Interpretation                                   |
| ---------------------------------------- | ------------------------------------------------ |
| `explorer.exe` only                      | Manual drag/drop or copy/paste is plausible      |
| `robocopy.exe` or `xcopy.exe`            | Tool-based file copy is plausible                |
| `cmd.exe` or PowerShell with copy syntax | Command-driven copy is plausible                 |
| No related process context               | File event and DLP evidence may still be primary |

---

## Priority 6 — Check USB / Removable Media Context

### Evidence Target

Identify whether Defender recorded USB or removable storage activity near the alert time.

### Query

```kql
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 2h;
let EndTime = AlertTime + 1h;
DeviceEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where ActionType has_any ("Usb", "USB", "Removable", "removable", "Drive", "Storage", "Mounted", "Mount", "RemovableMediaRemoved", "UsbDeviceDisconnected", "UsbDriveUnmounted")
    or AdditionalFields has_any ("Usb", "USB", "Removable", "removable", "Drive", "Storage")
| project
    Timestamp,
    DeviceName,
    ActionType,
    AccountUpn,
    InitiatingProcessAccountUpn,
    AdditionalFields
| order by Timestamp asc
```

### Review For

| Finding                                      | Interpretation                                                                                                             |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| USB/removable event near alert time          | Supports removable media presence                                                                                          |
| Event includes vendor/product/serial details | May identify the removable device                                                                                          |
| Event aligns with `D:\` file activity        | Strengthens USB copy timeline                                                                                              |
| No USB event found                           | Use the `D:\` path and file telemetry as primary evidence; consider targeted artifact collection if USB identity is needed |

---

## Priority 7 — Check Immediate Same-File Surrounding Activity

### Evidence Target

Determine whether the identified file was opened, renamed, modified, staged, or copied again around the alert.

### Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 24h;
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
    PreviousFolderPath,
    InitiatingProcessFileName,
    InitiatingProcessAccountUpn,
    SHA256
| order by Timestamp asc
```

### Review For

| Finding                                                | Interpretation                                        |
| ------------------------------------------------------ | ----------------------------------------------------- |
| File accessed or modified before USB alert             | User may have prepared or opened the file before copy |
| File renamed before USB alert                          | File identity should be confirmed through path/hash   |
| File copied to another local staging path before `D:\` | Possible preparation before removable transfer        |
| File appears after alert in another location           | Review for additional handling after DLP event        |

---

## Priority 8 — Check Nearby Removable Path Activity

### Evidence Target

Determine whether other files were copied to the same removable path around the same time.

### Query

```kql
let TargetUser = "user@domain.com";
let TargetDevice = "DEVICE-NAME";
let AlertTime = datetime(2026-01-01T12:00:00Z);
let StartTime = AlertTime - 30m;
let EndTime = AlertTime + 30m;
DeviceFileEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName =~ TargetDevice
| where InitiatingProcessAccountUpn =~ TargetUser or RequestAccountName has TargetUser
| where FolderPath startswith @"D:\"
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessAccountUpn,
    SHA256
| order by Timestamp asc
```

### Review For

| Finding                                 | Interpretation                                                        |
| --------------------------------------- | --------------------------------------------------------------------- |
| Only alerted file appears in `D:\` path | Activity may be limited to the alerted file                           |
| Multiple files appear in `D:\` path     | Broader removable media transfer may have occurred                    |
| Same process/user context across files  | Supports related file movement                                        |
| Different account/process context       | Review whether activity is unrelated or involves another user/session |

---

## Targeted Artifact Collection

Use Live Response only for artifact discovery and retrieval.

### File Metadata / Existence Check

Use this when the target path needs to be checked directly on the endpoint.

```text
fileinfo D:\<TARGET_FOLDER>\<TARGET_FILE_NAME>
```

Retrieve the target file only when appropriate and authorized for analysis.

```text
getfile D:\<TARGET_FOLDER>\<TARGET_FILE_NAME>
```

### Source File Check

Use this when the source file path from the alert needs to be checked directly.

```text
fileinfo C:\Users\<USERNAME>\<SOURCE_PATH>\<TARGET_FILE_NAME>
```

Retrieve the source file only when appropriate and authorized for analysis.

```text
getfile C:\Users\<USERNAME>\<SOURCE_PATH>\<TARGET_FILE_NAME>
```

### USB Device Identity

Use this when the investigation needs to identify the removable device associated with the `D:\` path.

```text
getfile C:\Windows\System32\config\SYSTEM
```

Review offline for:

```text
USBSTOR
MountedDevices
Volume GUID mappings
USB device serial/vendor/product metadata
```

### User Interaction With Target Path

Use this when file telemetry confirms `D:\` activity but the investigation needs user-profile support for interaction with the removable path.

```text
getfile C:\Users\<USERNAME>\AppData\Local\Microsoft\Windows\UsrClass.dat
```

Review offline for:

```text
ShellBags / BagMRU
Removable folder navigation
D:\ path interaction
```

---

## Timeline Fields

Use these fields to build the timeline:

| Field                    | Source                                                         |
| ------------------------ | -------------------------------------------------------------- |
| Alert time               | Purview DLP                                                    |
| File event time          | `DeviceFileEvents.Timestamp`                                   |
| USB/removable event time | `DeviceEvents.Timestamp`                                       |
| Process time             | `DeviceProcessEvents.Timestamp`                                |
| User                     | Purview / `InitiatingProcessAccountUpn` / `RequestAccountName` |
| Device                   | Purview / Defender tables                                      |
| File name                | Purview / `DeviceFileEvents.FileName`                          |
| Source path              | Purview / `DeviceFileEvents.FolderPath` / `PreviousFolderPath` |
| Target path              | Purview / `DeviceFileEvents.FolderPath`                        |
| Process                  | `InitiatingProcessFileName`                                    |
| Hash                     | `SHA256`                                                       |

---

## Finding Patterns

### Blocked Attempt

| Pattern                                                      | Interpretation |
| ------------------------------------------------------------ | -------------- |
| Purview shows violating action against `D:\` target path     |                |
| Defender shows source file activity but no target path write |                |
| Policy result indicates block                                |                |
| No matching file creation/modification at `D:\`              |                |

Likely conclusion:

```text
The user attempted to copy the identified file to removable media, but available evidence supports that the action was blocked before a confirmed destination write.
```

---

### Successful or Partially Successful Copy

| Pattern                                                          | Interpretation |
| ---------------------------------------------------------------- | -------------- |
| Purview shows violating action against `D:\` target path         |                |
| Defender shows file creation/modification at the same `D:\` path |                |
| User/process context matches the alerted user/device             |                |
| Hash or file name aligns between source and target               |                |

Likely conclusion:

```text
The identified file reached the removable media path. Further review should determine whether the transfer was fully successful, partial, or later remediated by policy/security controls.
```

---

### User-Driven Copy

| Pattern                                                 | Interpretation |
| ------------------------------------------------------- | -------------- |
| File event is tied to target user                       |                |
| Process context shows `explorer.exe`                    |                |
| Source and target paths align with manual file movement |                |
| USB/removable event aligns with alert time              |                |

Likely conclusion:

```text
The file copy activity appears consistent with a user-driven copy action from the target user's Windows session.
```

---

### Broader USB Transfer

| Pattern                                                  | Interpretation |
| -------------------------------------------------------- | -------------- |
| Other files appear in `D:\` path near alert time         |                |
| Same user/process context appears across multiple files  |                |
| Multiple files share the same removable destination path |                |

Likely conclusion:

```text
The DLP alert may represent one file within broader removable media transfer activity.
```

---

## Analysis Notes

Keep the investigation focused on the identified file first.

Separate these points:

| Question                                      | Meaning               |
| --------------------------------------------- | --------------------- |
| Did Purview report a USB copy violation?      | Alert fact            |
| Did Defender show the file at the `D:\` path? | Endpoint confirmation |
| Did the action succeed or get blocked?        | Transfer result       |
| Which user/process performed the action?      | Attribution           |
| Was anything else copied nearby?              | Scope expansion       |

Use UTC consistently in all notes and timelines.
