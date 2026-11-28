> **Legal Disclaimer**
>
> This repository is intended solely for malware analysis, reverse engineering research, and educational purposes. Malware samples were examined in an isolated laboratory environment.

<p align="center">
  <img src="../Images/Kapak.png" width="1000">
</p>

<h1 align="center">LazyWiper & DynoWiper Technical Analysis Report</h1>

<p align="center">
  Static Analysis • Dynamic Analysis • Reverse Engineering • YARA • MITRE ATT&CK
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Malware-Wiper-80040A?style=for-the-badge&labelColor=010101">
  <img src="https://img.shields.io/badge/Category-Data%20Destruction-80040A?style=for-the-badge&labelColor=010101">
  <img src="https://img.shields.io/badge/Platform-Windows-AC9D9D?style=for-the-badge&labelColor=1B1B1B">
  <img src="https://img.shields.io/badge/Language-PowerShell%20%2F%20Native-6E5D5D?style=for-the-badge&labelColor=010101">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Analysis-Static%20%2B%20Dynamic-AC9D9D?style=for-the-badge&labelColor=1B1B1B">
  <img src="https://img.shields.io/badge/Behavior-File%20Destruction-80040A?style=for-the-badge&labelColor=010101">
  <img src="https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-6E5D5D?style=for-the-badge&labelColor=010101">
  <img src="https://img.shields.io/badge/Detection-YARA-312F30?style=for-the-badge&labelColor=010101">
</p>

# Overview

On **December 29, 2025**, Poland's critical energy infrastructure and manufacturing sector were targeted in a cyber sabotage operation assessed to be associated with the **Sandworm (APT44)** threat actor, which is linked to **Unit 74455** within the Russian military intelligence service (GRU). The attack targeted more than 30 wind and photovoltaic power plants, a large combined heat and power (CHP) plant supplying heat to approximately half a million people, and a private company operating in the manufacturing sector. The primary objective of the operation was to irreversibly corrupt data on targeted systems and disrupt the operational activities of the affected organizations.

Following the initial system access, the attackers conducted `network discovery`, `credential harvesting`, and `lateral movement` activities within the `Active Directory` environment. During the subsequent stages of the operation, destructive malware was deployed to targeted systems.

Two different wiper tools, identified as **DynoWiper** and **LazyWiper**, were used during the destructive phase of the attack. Developed to operate in Windows environments, `DynoWiper` was observed in attacks targeting the energy sector. The malware scans the file system and writes pseudo-random data to specific regions of files, compromising their integrity and rendering them unusable. Rather than overwriting entire files, this approach targets selected offsets to achieve data destruction. The analyzed `DynoWiper` samples also contain a system restart mechanism following the destructive operations.

**LazyWiper**, which targeted the manufacturing sector, is a PowerShell-based data destruction script. The script compiles an embedded C# code block using `Add-Type`, making the `RandomByteWriter` class available for use. The class's `WriteRandomBytes` method writes 32-byte blocks of pseudo-random data into target files and advances the file pointer by 16 bytes after each write operation. As a result, approximately two-thirds of the file contents are overwritten, rendering the files unusable.

This report examines the `LazyWiper` and `DynoWiper` samples using static analysis, dynamic analysis, and reverse engineering techniques. The execution flows, system interactions, file targeting mechanisms, and data destruction routines of the malware are analyzed. The resulting technical indicators are also evaluated within the context of YARA rules and the MITRE ATT&CK framework.

---

# KB284726.ps1 Analysis

| | |
|-----------|-------|
| Name | KB284726 |
| MD5 | 4cb091e1adf824f406a315a087fa75fa |
| SHA256 | 033cb31c081ff4292f82e528f5cb78a503816462daba8cc18a6c4531009602c2 |
| File Type | PowerShell |

---

## Static Analysis

<p align="center">
<img src="../Images/1.png" width="900">
</p>

<p align="center">
<b>Figure 1.</b> PowerShell Script File Information
</p>

The first analyzed sample is a PowerShell script belonging to the `LazyWiper` malware. The file size of the analyzed script is approximately `2.68 KB`.

---

<p align="center">
<img src="../Images/2.png" width="900">
</p>

<p align="center">
<b>Figure 2.</b> Definition of C# Code Within the PowerShell Script
</p>

A C# code block is defined within the PowerShell script and assigned to the `$CSharpCode` variable. The code block contains a class named `RandomByteWriter`.

The `WriteRandomBytes` method defined within this class opens the file passed as a parameter and writes random bytes to specific regions of its contents.

---

<p align="center">
<img src="../Images/3.png" width="900">
</p>

<p align="center">
<b>Figure 3.</b> Disabling Windows Defender Real-Time Protection
</p>

Following the loading of the C# code into the PowerShell environment, the command `Set-MpPreference -DisableRealTimeMonitoring $True` is executed.

This command attempts to disable the real-time protection feature of Windows Defender. The objective is to make malicious activities performed on the system more difficult to detect in real time by antivirus software.

---

<p align="center">
<img src="../Images/4.png" width="900">
</p>

<p align="center">
<b>Figure 4.</b> Hostname-Based Environment Check
</p>

The script performs two separate checks to retrieve the target system's hostname.

First, the `[System.Net.Dns]::GetHostName` method retrieves the system hostname and converts it to lowercase. The resulting value is assigned to the `$s1` variable.

In the second stage, the computer name is retrieved through the `$env:COMPUTERNAME` environment variable and stored in `$s2`.

A `Contains("pe-dc")` check is then performed on both variables. If the hostname contains the string `pe-dc`, the `exit` command is executed, terminating the script.

---

<p align="center">
<img src="../Images/5.png" width="900">
</p>

<p align="center">
<b>Figure 5.</b> Defining Target Directories for File Discovery
</p>

Following the hostname check, the value `KB284726.ps1` is assigned to the `$slf` variable, which represents the script's own filename.

The `$targets` array is then initialized, with `C:\Users` added as the first target directory.

Next, the `Get-WmiObject -Class Win32_LogicalDisk` command is used to enumerate the logical disks on the system. The `DriveType=3` filter selects only local fixed disks.

Finally, the following directories are added to the target list:

- `C:\Program Files (x86)`
- `C:\Program Files`
- `C:\Windows`

As a result, the script constructs a list of target directories that enables it to scan user profiles, other local fixed disks, and Windows and program installation directories.

---

<p align="center">
<img src="../Images/6.png" width="900">
</p>

<p align="center">
<b>Figure 6.</b> Defining Target File Extensions
</p>

The script subsequently defines a comprehensive list of file extensions within the `$ext` variable to determine which file types will be targeted. The list includes files belonging to various categories, such as archives, databases, documents, certificates, engineering files, and system files.

The defined file extensions are presented in the following table.

| File Extensions | File Extensions | File Extensions |
|:---|:---|:---|
| `.rar` \| `.tar.gz` \| `.zip` \| `.7z` | `.json` \| `.xml` \| `.sql` \| `.dat` | `.bcp` \| `.bak` \| `.gho` \| `.erf` |
| `.edb` \| `.onepkg` \| `.pst` \| `.ldiff` | `.pcf` \| `.pfx` \| `.crt` \| `.key` | `.pcks` \| `.pcks12` \| `.pcks7` \| `.p7b` |
| `.pem` \| `.rtf` \| `.asd` \| `.wbk` | `.xlk` \| `.xlsx` \| `.xls` \| `.doc` | `.docx` \| `.odt` \| `.pdf` \| `.txt` |
| `.dit` \| `.pcp` \| `.old` \| `.png` | `.jpg` \| `.jpeg` \| `.img` \| `.vhd` | `.vsdx` \| `.vsd` \| `.vss` \| `.vib` |
| `.dll` \| `.exe` \| `.log` \| `.sln` | `.prj` \| `.proj` \| `.cad` \| `.dwg` | `.nwf` \| `.nwd` \| `.nwc` \| `.ddf` |
| `.dt` \| `.1cd` \| `.adt` \| `.epf` | `.cfe` \| `.acd` \| `.xsd` \| `.vbm` | `.sta` \| `.xdw` \| `.ger` \| `.cfl` |
| `.bkp` | | |

**Table 1. Targeted File Extensions**

The extensive range of file extensions indicates that the malware does not target a single file type. Instead, it targets a broad range of files with varying levels of importance to users and the operating system.

---

<p align="center">
<img src="../Images/7.png" width="900">
</p>

<p align="center">
<b>Figure 7.</b> Scanning and Renaming Target Files
</p>

The directories defined in the `$targets` variable are scanned recursively, including their subdirectories, using `Get-ChildItem -Recurse`. The `-Exclude` parameter excludes `KB284726.ps1` and `powershell.exe`, while `-Include $ext` selects only files with the previously defined extensions.

The discovered files are processed within a `try-catch` block. New filenames consisting of four randomly generated lowercase letters are created using `Get-Random`, and the files are renamed using `Rename-Item -Force`. Following a successful renaming operation, the file corruption process is initiated. Finally, the `shutdown /r /t 0` command is executed, causing the system to restart without any delay.

---

<p align="center">
<img src="../Images/8.png" width="900">
</p>

<p align="center">
<b>Figure 8.</b> Appearance of the Target Image Before File Modification
</p>

Following the file discovery and renaming operations described in the previous stage, a sample image is used to observe the effects of the modifications performed on a targeted file.

The image represents the original state of the file before the malware modifies its contents. At this stage, the image content and file integrity remain intact.

In the following stage, the effects of the random byte-writing operation performed by the `WriteRandomBytes` method defined in the embedded C# code are examined. This allows the differences between the original and modified files to be observed.

---

<p align="center">
<img src="../Images/9.1.png" width="900">
</p>

<p align="center">
<b>Figure 9.</b> Comparison of the Original and Modified Image
</p>

To determine the impact of the file modification, the byte sequences of the original `a.png` file and the file renamed to `sbdw` after processing were compared.

The PNG signature bytes (`89 50 4E 47 0D 0A 1A 0A`) located at the beginning of the original file were overwritten with random data in the modified file. Furthermore, the modification was not applied to the entire file in a single operation. Instead, the `WriteRandomBytes` method writes 32-byte blocks and advances the file pointer by 16 bytes after each write operation.

This comparison demonstrates that the malware does not merely rename files; it also corrupts their contents by overwriting specific regions with random data. The destruction of the PNG signature and image data prevents the file from being opened normally.

---

<p align="center">
<img src="../Images/10.png" width="900">
</p>

<p align="center">
<b>Figure 10.</b> DynoWiper Samples Selected for Analysis
</p>

Four different samples belonging to the DynoWiper malware were examined as part of this analysis. During the examination, these samples were classified into two groups based on their behavioral and structural differences. The `Source.exe` and `dynacom_update.exe` samples constitute the first group, while `schtask.exe` belongs to the other group. The primary differences between the samples involve the sequence of file corruption and deletion operations, as well as their system shutdown behavior.

---

# Schtask.exe Analysis

| | |
|-----------|-------|
| Name | Schtask |
| MD5 | 75fec5afb2deebab6dd9c16d9de35032 |
| SHA256 | 60c70cdcb1e998bffed2e6e7298e1ab6bb3d90df04e437486c04e77c411cae4b |
| File Type | PE32/EXE |

---

## Static Analysis

<p align="center">
<img src="../Images/11.png" width="900">
</p>

<p align="center">
<b>Figure 11.</b> Basic PE Information of the DynoWiper Sample
</p>

An examination of the basic properties of the analyzed `schtask.exe` file reveals that the sample is in the 32-bit Portable Executable (PE32) format.

Based on the file properties, the sample has a file size of approximately 163.50 KB.

---

<p align="center">
<img src="../Images/12.png" width="900">
</p>

<p align="center">
<b>Figure 12.</b> Program Database (PDB) Information Embedded in the Malware
</p>

The analyzed `DynoWiper` sample contains a `Program Database (PDB)` path that provides information about its compilation environment. The identified string is as follows:

```text
C:\Users\vagrant\Documents\Visual Studio 2013\Projects\Source\Release\Source.pdb
```

The `vagrant` user directory and project folder structure provide information about the compilation environment.

---

## Dynamic Analysis

<p align="center">
<img src="../Images/13.png" width="900">
</p>

<p align="center">
<b>Figure 13.</b> Initialization of the MT19937 Algorithm
</p>

The analyzed function initializes the state of the `Mersenne Twister (MT19937)` pseudorandom number generation algorithm. A 624-element array is generated using the seed value `5489` and the constant `1812433253`. Once the process is completed, the index value is set to `624`, and the memory address of the initialized data structure is returned through the `this` pointer.

---

<p align="center">
<img src="../Images/14.png" width="900">
</p>

<p align="center">
<b>Figure 14.</b> Pseudorandom Data Generation Using MT19937 with a Dynamic Seed
</p>

The analyzed function initializes the `Mersenne Twister (MT19937)` algorithm using a seed obtained through `std::_Random_device`. Following the initialization of the 624-element state array, the `twist` and `tempering` operations are applied to generate 16 bytes of pseudorandom data. The resulting bytes are written to a memory region located 5000 bytes beyond the object's base address. Unlike the previous function, this implementation uses a dynamic seed instead of a fixed seed and executes the MT19937 algorithm not only for initialization but also to generate a 16-byte output.

---

<p align="center">
<img src="../Images/15.png" width="900">
</p>

<p align="center">
<b>Figure 15.</b> Detection of Logical Drives on the System
</p>

The analyzed function uses the `GetLogicalDrives` API to identify logical drives on the system. Existing drives between `A:` and `Z:` are checked, and their root directory paths are constructed. The `GetDriveTypeW` API is then used to determine drive types, selecting only fixed disks (`DRIVE_FIXED`) and removable drives.

---

<p align="center">
<img src="../Images/16.png" width="900">
</p>

<p align="center">
<b>Figure 16.</b> Conversion of a Unicode Drive Path to UTF-8
</p>

The `sub_EC2180` function uses the `WideCharToMultiByte` API to convert the drive path from Unicode to `UTF-8`.

---

<p align="center">
<img src="../Images/17.png" width="900">
</p>

<p align="center">
<b>Figure 17.</b> Preparation of the Directory Search Path
</p>

In the analyzed function, the UTF-8 directory path is converted into Unicode. The `\\*` expression is then appended to the existing directory path to enable the enumeration of all entries within the directory. Directory enumeration is initiated using the `FindFirstFileW` API, and information about the first discovered entry is stored in the `FindFileData` structure.

---

<p align="center">
<img src="../Images/18.png" width="900">
</p>

<p align="center">
<b>Figure 18.</b> Access Operations Performed on Discovered Files and Directories
</p>

The malware accesses the `C:\` root directory and enumerates its entries through the `QueryDirectory` operation. The `Program Files (x86)` directory is also opened and its contents are enumerated. However, since it is included in the excluded directory list, recursive scanning is not performed within this directory.

---

<p align="center">
<img src="../Images/19.png" width="900">
</p>

<p align="center">
<b>Figure 19.</b> Excluded Directory List
</p>

During the analysis, the `FindFileData.dwFileAttributes` field is used to determine whether a discovered entry is a directory. Directories are checked against the predefined exclusion list through the `sub_EC5430` and `sub_EC4AC0` functions. Directories that do not match any excluded entry are passed back to the `sub_EC2500` function, enabling recursive scanning of their subdirectories. Directories included in the exclusion list are omitted from the scanning process.

| Directory Name | Directory Name |
| ------------------------ | -------------------- |
| `system32` | `windows` |
| `program files` | `program files(x86)` |
| `temp` | `recycle.bin` |
| `$recycle.bin` | `boot` |
| `perflogs` | `appdata` |
| `documents and settings` | — |

**Table 2. Excluded Directories**

---

<p align="center">
<img src="../Images/20.png" width="900">
</p>

<p align="center">
<b>Figure 20.</b> Writing 16 Bytes of Data to Files
</p>

The `sub_192B30` function opens the target file using the provided file path and retrieves its size through the `GetFileSize` API. Before performing write operations, it attempts to modify the file attributes using `SetFileAttributesW`. It then calls the `CreateFileW` API with `GENERIC_READ | GENERIC_WRITE` access rights.

The function seeks to the beginning of the file and writes 16 bytes of data located at `this + 5000` using `WriteFile`. If the file size exceeds 16 bytes, the `sub_192900` function is called to generate write offsets based on the file size. The function then seeks to each generated offset using `SetFilePointerEx` and writes the same 16-byte data block again. This modifies not only the beginning of the file but also its contents at several other selected offsets.

---

<p align="center">
<img src="../Images/21.1.png" width="900">
</p>

<p align="center">
<b>Figure 21.</b> Comparison of Original and Corrupted File Contents
</p>

The first 32-byte section of the original file, which contains readable text, has been overwritten with different byte values, resulting in corrupted characters. However, the text content in the subsequent sections of the file remains largely intact in the displayed comparison. This modification is consistent with the 16-byte write operations observed in the `sub_192B30` function.

---

<p align="center">
<img src="../Images/22.png" width="900">
</p>

<p align="center">
<b>Figure 22.</b> Directory Enumeration and File Deletion Attempts
</p>

The `sub_192290` function enumerates files and subdirectories within the provided directory using the `FindFirstFileW` and `FindNextFileW` APIs. After excluding the `.` and `..` entries, the current directory path is combined with the discovered entry name to construct the full file path.

The `dwFileAttributes & 0x10` check determines whether the entry is a directory. For directory entries, the malware attempts to modify their attributes to `FILE_ATTRIBUTE_NORMAL (0x80)` using the `SetFileAttributesW` API.

Following the directory check, the `DeleteFileW` API is called outside the conditional block for every entry. Consequently, regular files are directly targeted for deletion, while deletion attempts are also made against directory entries. However, `DeleteFileW` is not the standard API for deleting directories, so the success of these calls should not be assumed.

---

# dynacom_update.exe Analysis

| | |
|-----------|-------|
| Name | dynacom_update |
| MD5 | a727362416834fa63672b87820ff7f27 |
| SHA256 | 835b0d87ed2d49899ab6f9479cddb8b4e03f5aeb2365c50a51f9088dcede68d5 |
| File Type | PE32/EXE |

---

## Static Analysis

<p align="center">
<img src="../Images/23.png" width="900">
</p>

<p align="center">
<b>Figure 23.</b> PE Information of the dynacom_update File
</p>

The analyzed `dynacom_update.exe` file is in the 32-bit Portable Executable (PE32) format and has a file size of approximately 163.50 KB.

---

<p align="center">
<img src="../Images/24.png" width="900">
</p>

<p align="center">
<b>Figure 24.</b> Comparison of the Execution Flows of dynacom_update and schtask
</p>

Both samples call the `sub_401F40`, `sub_402E40`, and `sub_402F30` functions, which perform similar operations. However, the execution order differs between the two samples.

`dynacom_update.exe` enables the `SeShutdownPrivilege` privilege and triggers a system shutdown through the `ExitWindowsEx` API. In contrast, `schtask.exe` introduces a five-second delay before the function call and does not perform any system shutdown operation in the displayed execution flow.

## Dynamic Analysis

<p align="center">
<img src="../Images/25.1.png" width="900">
</p>

<p align="center">
<b>Figure 25.</b> Use of the Same MT19937 Initialization Algorithm in dynacom_update.exe and schtask.exe
</p>

The code of the `sub_403A90` and `sub_403A30` functions is identical. Both functions generate a 624-element MT19937 state array using the initial seed value `5489` and the multiplier `1812433253`.

---

<p align="center">
<img src="../Images/27.1.png" width="900">
</p>

<p align="center">
<b>Figure 27.</b> Comparison of Directory Enumeration and Blacklist Checks
</p>

Directory contents are enumerated using the `FindFirstFileW` and `FindNextFileW` APIs. Subdirectories are recursively scanned after being checked against specific blacklist conditions, and files are passed to the `sub_402B30` function. This execution flow is identical in both samples.

---

<p align="center">
<img src="../Images/28.1.png" width="900">
</p>

<p align="center">
<b>Figure 28.</b> Comparison of Functions Attempting to Delete Recursively Discovered Entries
</p>

The analyzed functions enumerate directory contents using the `FindFirstFileW` and `FindNextFileW` APIs. After excluding the `.` and `..` entries, a full file path is constructed for each entry, and its directory status is determined through the `dwFileAttributes & 0x10` check. The overall execution flow is identical in both samples.

---

<p align="center">
<img src="../Images/29.png" width="900">
</p>

<p align="center">
<b>Figure 29.</b> System Restart Through ExitWindowsEx
</p>

In this sample, the malware opens the access token of the current process and attempts to enable the `SeShutdownPrivilege` privilege. It then invokes `ExitWindowsEx(6, 0x20003)` with the `EWX_REBOOT` and `EWX_FORCE` flags to request a forced system restart. This operation is intended to restart the system following the destructive activities.</p>

---

# **MITRE ATT&CK**

| Execution | Persistence | Defense Evasion | Credential Access | Discovery | Collection | Command & Control | Exfiltration | Impact |
|---|---|---|---|---|---|---|---|---|
| Native API (**T1106**) | — | Masquerading (**T1036**) | — | File and Directory Discovery (**T1083**) | — | — | — | Data Destruction (**T1485**) |
| Command and Scripting Interpreter: PowerShell (**T1059.001**) | — | Selective Exclusion (**T1679**) | — | Local Storage Discovery (**T1680**) | — | — | — | System Shutdown/Reboot (**T1529**) |
| — | — | Delay Execution (**T1678**) | — | Peripheral Device Discovery (**T1120**) | — | — | — | — |
