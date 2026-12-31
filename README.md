# Lab Project Write-up

**Lee Jia Wei** | Windows Digital Forensics Investigation

*Project was done in a private lab. No company or customer data is shown.*

---

## Windows Digital Forensics Investigation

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
