                FileAnaliz3r — Forensic Hot Zone Finder

FileAnaliz3r is an advanced Linux forensic analysis utility designed
to detect suspicious file activity, timestamp inconsistencies,
on-disk evidence correlations, metadata anomalies, and potential 
tampering. It is built around the concept of correlating file-level 
events (ctime, mtime, atime, btime) with a known "suspicious process 
start time" to identify files that were touched during critical 
incident windows.

The tool also incorporates deep EXT4 metadata extraction, hashing, 
timeline validation, and anomaly detection, making it a powerful 
lightweight forensic instrument for investigators, researchers, 
and security analysts.

FEATURES

1. Timestamp Correlation Engine
   - Compares ctime, mtime, atime, and btime against a user-provided
     suspicious timestamp.
   - Flags any timestamps falling within ±30 seconds of the event.
   - Color-coded output for fast visual triage.

2. EXT4 Metadata Extraction
   - Automatically detects when a file resides on an EXT filesystem.
   - Uses debugfs to extract:
       • Inode data.
       • File extents.
       • Extended timestamps.
       • Flags and permissions.
       • Block allocations.
       • Inode checksum.
   - Provides the clearest possible view into raw filesystem metadata.

3. SHA256 Integrity Baseline
   - Computes a cryptographic hash for every file.
   - Allows investigators to detect silent content tampering.
   - Ideal for preserving or comparing chain-of-custody snapshots.

4. Timestamp Anomaly Detection
   - Identifies unusual or impossible conditions, such as:
       • Future timestamps.
       • Implausibly old timestamps.
       • Isolated atime manipulations.
       • Sudden unexplained ctime spikes.
   - Highlights inconsistencies that often indicate tampering or
     rapid automated modification.

5. Cross-File Consistency Analysis
   - When multiple files are analyzed, the tool checks for shared 
     timestamp patterns.
   - Detects:
       • Batch modifications.
       • Mass “touch” operations.
       • Coordinated metadata rewrites.

6. Birth Time (btime / crtime) Display
   - Displays btime when supported by the filesystem.
   - Helps investigators determine the true creation moment of a file.

USAGE

1. Ensure the script is executable: chmod +x fileanaliz3r.sh

2. Run with sudo for full metadata access: sudo ./fileanaliz3r.sh

3. Enter the suspicious process start time in the format: YYYY-MM-DD HH:MM:SS

4. Provide up to five file paths for examination.

5. Review the color-coded forensic output table, along with the raw 
   EXT4 metadata and anomaly analysis.

INTERPRETING OUTPUT

GREEN  — Normal timestamp/activity.
YELLOW — Timestamp occurs within ±30 seconds of the suspicious event.
RED    — Anomaly detected (future time, improbable values, etc.)

Additionally:
- SHA256 hash changes indicate content modification.
- Mismatched CTIME compared to MTIME may indicate metadata rewrites.
- Identical timestamps across multiple files may suggest scripted 
  or batch modifications.

REQUIREMENTS

- Linux system.
- bash shell.
- stat, sha256sum, printf (coreutils).
- debugfs (for EXT4 inode extraction).
- root privileges recommended for full access.

KNOWN LIMITATIONS

- Filesystems that do not support btime will show "N/A".
- Some network filesystems may not expose ctime/mtime reliably.
- EXT4 extraction requires debugfs and root access.
- This tool cannot detect perfectly forged metadata created using
  advanced anti-forensic filesystem manipulation tools.

LEGAL DISCLAIMER

FileAnaliz3r is provided for lawful forensic analysis, research, 
education, and system integrity auditing. You are solely responsible 
for ensuring that you have authorization to examine any system or 
file with this tool. Unauthorized access or unauthorized forensic 
analysis may violate local, federal, or international law.

The authors and contributors of FileAnaliz3r assume no liability 
for misuse, data loss, system damage, or legal consequences that 
may arise from the use of this script or associated documentation.  
Use FileAnaliz3r entirely at your own risk.