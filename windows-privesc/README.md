# Windows PrivEsc

Local Windows enumeration, credential hunting, token/privilege abuse, WMI operations, and privilege escalation paths. Start with [AD Enumeration](../ad/enumeration.md) if you need domain context alongside local triage.

| Page | Focus |
|---|---|
| [Checklist](checklist.md) | First 60 seconds triage, 10-phase enumeration, automated tools, file transfers & port map |
| [Tokens & Potato Attacks](tokens-and-potatoes.md) | Access tokens, `AdjustTokenPrivileges`, all Potato variants, `SYSTEM` / `TrustedInstaller`, `tscon` RDP hijack |
| [Credential Dumping](credential-dumping.md) | LSASS, SAM, LSA Secrets, `NTDS.dit`, and Cached Domain Credentials (`DCC2`) |
| [Local PrivEsc](local-privesc.md) | Services, DLL hijacking, `AlwaysInstallElevated`, scheduled tasks, UAC bypass, creds, CVEs, WSL |
| [WMI Attacks](wmi-attacks.md) | `wmic`/`CIM`, `impacket-wmiexec`/`SharpWMI`, Event Subscriptions, Shadow Copy `NTDS.dit`, `COR_PROFILER`, detection |
| [Privileged Group Abuses](group-abuses.md) | `Server Operators`, `DnsAdmins` link, and `AD Recycle Bin` |
| [UAC Abuse](uac-abuse.md) | Active Directory `userAccountControl` flag modifications (`bloodyAD`) |
