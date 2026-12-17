# BloodHound & SharpHound

BloodHound handles **relationship collection and attack-path analysis** using graph theory to identify paths to high-value targets. For protocol enumeration, see [NetExec (`nxc`)](netexec.md); for executing LDAP/SAMR object modifications, see [BloodyAD](bloodyad.md).

## Data Collection

### Windows (`SharpHound.exe` / `SOAPHound.exe`)

```cmd
.\SharpHound.exe -c All
.\SharpHound.exe -c All,GPOLocalGroup --zipfilename output.zip
.\SharpHound.exe -c DCOnly
.\SharpHound.exe --CollectionMethod Session --Loop --Loopduration 05:00:00

runas /netonly /user:<DOMAIN>\<USERNAME> cmd.exe
SharpHound.exe -d <DOMAIN>

SOAPHound.exe --showstats -c c:\temp\cache.txt
SOAPHound.exe -c c:\temp\cache.txt --bhdump -o c:\temp\bloodhound-output
```

### Linux (`bloodhound-python`)

```bash
bloodhound-python -d <DOMAIN> -u '<USERNAME>' -p '<PASSWORD>' -c All -ns <DC_IP> -o ./output/
bloodhound-python -d <DOMAIN> -u '<USERNAME>' -p '<PASSWORD>' -c All --zip -ns <DC_IP>
```

## Key Relationships

| Edge | Meaning |
| :--- | :--- |
| `GenericAll` | Full control over object |
| `GenericWrite` | Write any property |
| `WriteDACL` | Modify ACL (grant yourself rights) |
| `WriteOwner` | Change object owner |
| `ForceChangePassword` | Reset password without knowing current |
| `AddMember` | Add users to group |
| `AllExtendedRights` | Includes replication rights (DCSync) |

## Useful Neo4j / BloodHound CE Queries

For the complete BloodHound CE Cypher query reference (enumeration, ACL abuse, delegation, ADCS, lateral movement, privilege escalation, persistence, and detection), see [BloodHound Cypher Queries](bloodhound-cypher.md).

```cypher
// AS-REP Roastable (BloodHound CE uses dontreqpreauth; legacy BH uses dontrepreauth)
MATCH (u:User {dontreqpreauth: true, enabled: true}) RETURN u

// Kerberoastable
MATCH (u:User {hasspn: true, enabled: true}) RETURN u

// Shortest path to Domain Admins
MATCH p=shortestPath((u:User {name: '<USERNAME>@<DOMAIN>'})-[*1..15]->(g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})) RETURN p

// Unconstrained Delegation computers
MATCH (c:Computer {unconstraineddelegation: true, enabled: true}) RETURN c

// LAPS enabled
MATCH (c:Computer {haslaps: true}) RETURN c
```
