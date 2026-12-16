# Port 161 / 162 - SNMP (UDP)

Simple Network Management Protocol (SNMP) monitors and manages network devices (routers, switches, servers, IoT) over UDP `161` (queries) and UDP `162` (traps).

- **MIB (Management Information Base)**: Standardized ASCII tree hierarchy listing queryable SNMP objects.
- **OID (Object Identifier)**: Dot-notated integer address of a node in the MIB tree.
- **SNMPv1 / SNMPv2c**: Unencrypted; uses plaintext **community strings** (e.g., `public`, `private`, `secret`) for access control.
- **SNMPv3**: Adds username/password authentication and transmission encryption.

## Enumeration Tools

### `snmp-check`

```bash
sudo nmap -sU -sV -p 161 <TARGET_IP>
snmp-check <TARGET_IP>
```

### `snmpwalk`

```bash
snmpwalk -v1 -c public <TARGET_IP>
snmpwalk -v2c -c public <TARGET_IP>
```

### `onesixtyone` (Community String Brute-Force)

```bash
onesixtyone -c /opt/useful/seclists/Discovery/SNMP/snmp.txt <TARGET_IP>
```

### `braa` (OID Brute-Force)

```bash
braa <COMMUNITY_STRING>@<TARGET_IP>:.1.3.6.*
braa public@<TARGET_IP>:.1.3.6.*
```

### Nmap SNMP Scripts

```bash
sudo nmap -sU -p 161 --script snmp-sysdesc <TARGET_IP>
sudo nmap -sU -p 161 --script snmp-processes <TARGET_IP>
sudo nmap -sU -p 161 --script snmp-win32-software <TARGET_IP>
sudo nmap -sU -p 161 --script snmp-interfaces <TARGET_IP>
nmap -sU -p 161 --script=snmp-brute <TARGET_IP>
nmap -sU -p 161 --script snmp-* <TARGET_IP> > snmp_output
```
