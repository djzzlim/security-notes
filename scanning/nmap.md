# Nmap

Back to [Scanning](README.md) | Related: [Reconnaissance](reconnaissance.md)

## Quick Service Scan

```bash
nmap -Pn -sC -sV -oA scans/initial <TARGET_IP>
```

## Full TCP Scan

```bash
nmap -Pn -sS -p- --min-rate 1000 -oA scans/all-tcp <TARGET_IP>
```

Then scan only the discovered ports with scripts and version detection:

```bash
nmap -Pn -sC -sV -p <PORT_LIST> -oA scans/targeted <TARGET_IP>
```

## UDP

```bash
sudo nmap -Pn -sU --top-ports 50 <TARGET_IP>
```

## Service Checks

```bash
# SMB discovery and shares
nmap -Pn -p 139,445 --script smb-os-discovery,smb-enum-shares <TARGET_IP>

# SMB vulnerability scripts
nmap -Pn -p 139,445 --script smb-vuln* <TARGET_IP>

# SMB signing
nmap -Pn -p 445 --script smb2-security-mode <TARGET_IP>
```

## Output

* Use `-oA <NAME>` to keep normal, XML, and grepable output.
* Use `-v` when a scan will take time.
* Follow up on open ports with the relevant [service page](../services/README.md).
* Do not publish real target addresses or scan output containing sensitive data.
