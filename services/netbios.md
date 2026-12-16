# Port 137 / 138 - NetBIOS (UDP)

Used for file and printer sharing. NetBIOS names are 16 characters (15 characters for the name, 16th character for the service type).

## Nmap Enumeration

```bash
nmap -sV -v --script nbstat.nse <TARGET_IP>
nmap -sU -p 137 --script nbstat.nse <TARGET_IP>
nmap -sU --top-ports 25 <TARGET_IP>
```

## `nmblookup`

Find the NetBIOS computer name of a Samba/Windows server:

```bash
nmblookup -A <TARGET_IP>
```
