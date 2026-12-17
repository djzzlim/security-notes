# Lateral Movement

Move from one host or account to another only when it is in scope and necessary to demonstrate impact. Every Windows lateral movement technique abuses a legitimate remote management or software distribution channel.

---

## Credential Material Types

| Material | What It Is | Lateral Movement Support |
|---|---|---|
| Plaintext password | Cleartext credential | Direct auth on all protocols |
| NTLM hash | `MD4(UTF16LE(password))` | Pass-the-Hash (SMB, WMI, WinRM, MSSQL, DCOM, RDP Restricted Admin) |
| Kerberos TGT / TGS | Ticket Granting Ticket / Service Ticket | Pass-the-Ticket (`KRB5CCNAME`, `Rubeus ptt`) |
| AES256 / AES128 key | Kerberos long-term key | Overpass-the-Hash (`impacket-getTGT -aesKey`) |

---

## Pre-Flight Checks

```bash
# 1. Verify credentials & local admin access ([+] Pwn3d!)
nxc smb <TARGET_IP> -u '<USERNAME>' -H '<NT_HASH>'
nxc smb <SUBNET>/24 -u '<USERNAME>' -H '<NT_HASH>'

# 2. Check open management ports
nmap -p 22,135,139,445,3389,5985,5986 <TARGET_IP>

# 3. Check Defender / AV status (if session already exists)
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -x 'powershell Get-MpComputerStatus'
```

---

## Operational Comparison

| Technique | Port | Requires | Leaves Service | File on Disk | Auth Support | Noise / Notes |
|---|---|---|---|---|---|---|
| **PsExec** | `445` | Admin share (`ADMIN$`) | Yes (`PSEXESVC`) | Yes | Pass, PtH, Kerb | Noisy; quick shell |
| **SMBExec** | `445` | Admin share | Temp service | No | Pass, PtH, Kerb | Medium |
| **ATExec** | `445` | Admin share | Scheduled task | No | Pass, PtH, Kerb | Medium; single command |
| **WMIExec** | `135` + dynamic | Local admin | No | No | Pass, PtH, Kerb | Stealthier; preferred |
| **WinRM / `evil-winrm`** | `5985` / `5986` | WinRM enabled | No | No | Pass, PtH, Kerb | Clean interactive shell |
| **DCOM (`MMC20`)** | `135` + dynamic | Local admin | No | No | Pass, PtH, Kerb | Very stealthy |
| **RDP** | `3389` | RDP enabled | No | No | Pass, PtH (RAM) | Noisy; GUI access |
| **SSH** | `22` | OpenSSH enabled | No | No | Pass, Key | Stealthy; native on Win10/2019+ |
| **WSUS / SCCM** | Internal | WSUS / SCCM admin | No | No | Admin / MITM | Mass deployment |

---

## Detection & Hardening

### Key Event IDs

| Event ID | Meaning | Protocol / Technique |
|---|---|---|
| `4624` / `4625` | Successful / Failed logon (`Type 3` network, `Type 10` RDP) | All |
| `4648` | Explicit credential logon (`runas`) | All |
| `4672` | Special privileges assigned | Admin logon |
| `4688` | Process created (`WmiPrvSE`, `wsmprovhost`, `mmc.exe`) | WMI, WinRM, DCOM, SMB |
| `5140` / `7045` | Network share accessed / New service installed | SMB (`PsExec`, `smbexec`) |
| `4698` | Scheduled task created | `atexec`, GPO |
| `4778` / `4779` | RDP session connect / disconnect | RDP |
| Sysmon `1` / `3` | Process creation / Network connection | All |

### Key Mitigations

- Block `TCP 445` between workstations via Windows Firewall; enforce LAPS for unique local admin passwords.
- Enable **Protected Users**, **Credential Guard**, and **Network Level Authentication (NLA)**; disable Restricted Admin Mode when not needed.
- Restrict WinRM/WMI/DCOM to jump hosts, force WSUS over HTTPS with signed updates, and enforce SSH key-only auth.

---

## Record & Cleanup

* Source host and account
* Destination host
* Authentication material used
* Network path
* Access obtained
* Cleanup required (remove uploaded payloads, temporary services, scheduled tasks, WMI subscriptions, or firewall/registry changes)
