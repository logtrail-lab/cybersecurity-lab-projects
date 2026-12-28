# Lab Project Write-ups

**Lee Jia Wei** | Monitoring & Detection Engineering | Windows Digital Forensics Investigation

*Both projects were done in a private lab. No company or customer data is shown.*

---

## 1. Monitoring & Detection Engineering

### Summary

I built 6 detection rules in Elastic SIEM for a small Windows domain, mapped to MITRE ATT&CK, and tested each one with a simulated action, and all 6 triggered.

### Lab setup

- **Computers:** one domain controller (DC) and one domain-joined PC (soctester).
- **Logging:** Windows Advanced Audit Policy, set through Group Policy.
- **SIEM:** Elastic SIEM / Kibana.

### The 6 rules and test results

| Rule | MITRE ATT&CK | How I tested it | Triggered? |
|---|---|---|---|
| Suspicious PowerShell Command Line | T1059.001 | Ran an encoded, harmless command: `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA` | Yes |
| Sus-Local System Discovery | T1082 | Ran `systeminfo`. | Yes |
| Domain account/group discovery | T1087.002, T1069.002 | Listed domain users and groups: `net user /domain`, `net group /domain` | Yes |
| Persistence via Scheduled Task | T1053.005 | Created a test task. | Yes |
| Possible Kerberoasting Activity | T1558.003 | Requested a ticket for a test service account. | Yes |
| Archive Creation and Outbound Transfer | T1560.001, T1048 | Zipped a dummy file and copied it out. | Yes, after enabling Audit File Share |

### Example: Suspicious PowerShell Command Line

**Why it matters:** Attackers often encode PowerShell commands to hide what they do.

**Query:**

```
(event.code: "4688" and process.name: "powershell.exe" and process.command_line: (*-enc* or *-Enc* or *-ENC*))
or
(event.code: "4104" and powershell.file.script_block_text: (*DownloadString* or *FromBase64String* or *EncodedCommand*))
```

**What the alert showed:**

| Field | Value |
|---|---|
| Time | 2026-12-06 04:54:58 (UTC) |
| Computer / user | desktop-tvgfod0 / soctester |
| Started by | powershell.exe |
| Command Line | `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA` |
| Decoded | `whoami` |

### How I Investigated it

1. Decoded the command to see what it did.
2. Checked the parent process to identify which program started PowerShell, and whether that's normal for this user.
3. Searched the 30 minutes before and after the alert for logins and new processes on the same PC.
4. Searched whether any other computer ran the same command.

**Verdict:** Benign true positive for the rule. The rule worked correctly. The activity was harmless because it was my own test, and it only ran `whoami`, which shows the current user. No other activities were found.

**What I would do in a real SOC**
If the user did not expect this command, I would escalate to L2 with the decoded command, the parent process and the timeline (UTC+8), and follow the playbook on isolating the PC.

**What I learned**
An alert is only the start. I still need to check the user, the parent process and the command before deciding if it is harmful.

---

## 2. Windows Digital Forensics Investigation

### Summary

I collected evidence from a live Windows Domain Controller and reconstructed two separate clusters of activity: a Kerberoasting attempt against the `svc_sql` service account, and a reconnaissance session.

### Lab setup

- **Computers:** one domain controller (DC).
- **Acquisition:** live acquisition of event logs, registry hives and the Master File Table ($MFT) via FTK Imager.
- **Analysis tools:** EvtxECmd to parse the .evtx files, Timeline Explorer to sort and filter the parsed events.
- **Chain of custody:** recorded the SHA-256 hash of every acquired artefact before analysis and worked on copies only.

### Evidence collected

| Evidence | Tool | What it can show |
|---|---|---|
| Windows event logs | FTK Imager, then EvtxECmd | Logons, process creation, PowerShell activity, Kerberos ticket requests. |
| Registry hives | FTK Imager | System configuration and persistence mechanisms. |
| Master File Table ($MFT) | FTK Imager | Files created, changed or deleted. |
| Sysmon Operational log | Forwarded to Elastic SIEM | Process creation with full command line and SHA-256 hash, cross-checked against the Security log. |

### Timeline

| Time (UTC) | Event ID | What happened | Why it matters |
|---|---|---|---|
| 2026-12-05 12:17:59 | 4624 | Successful network logon (Logon Type 3) from source IP 172.16.50.51. | Start of the activity. |
| 2026-12-05 12:17:59 | 4769 | A service ticket was requested for `svc_sql` with RC4 encryption (0x17). | Common sign of Kerberoasting. |
| 2026-12-06 04:54:58 | 4104 | Encoded PowerShell was run, decoded to `whoami`. | Possible attempt to hide a command. |
| 2026-12-06 05:13:41 – 06:22:05 | 4688 | Ran discovery commands: `net localgroup`, `systeminfo`, `net user /domain`, `net group "Domain Admins" /domain`, `csvde`. | Looking for accounts and groups across the domain. |

**Why it matters:** RC4 is the ticket encryption type attackers deliberately target, because an RC4 ticket is far faster to crack offline than an AES one — requesting a service ticket for an account like this, right after a TGT, is the standard signature of a Kerberoasting attempt.

### How I Investigated it

1. Parsed the Security, PowerShell Operational and Sysmon logs with EvtxECmd and loaded them into Timeline Explorer.
2. Filtered on logon (4624), Kerberos (4768/4769) and process creation (4688 / Sysmon Event ID 1) events, then sorted by time.
3. Decoded the PowerShell `-EncodedCommand` value to confirm what it ran.
4. Cross-checked the ticket's encryption type (RC4 / 0x17) against the service name (`svc_sql`) to confirm this matched the Kerberoasting pattern rather than ordinary service ticket use.

**Verdict:** Confirmed attack chain, carried out as part of my own test, not a real external compromise. Both the Kerberoasting ticket request and the later discovery commands are genuine, evidence-backed events: the event IDs, ticket encryption type and commands match exactly what a real attacker's actions would produce, so the detection and forensic process holds even though I simulated the activity myself for this lab.

**What I would do in a real SOC**
I would escalate this to IR with the hash-verified evidence and timeline, reset the `svc_sql` password immediately, and check for other accounts still issuing RC4 tickets.
