# BloodHound & SharpHound

BloodHound maps Active Directory relationships using graph theory to identify attack paths to Domain Admin.

## Data Collection

### Windows (`SharpHound.exe` / `SOAPHound.exe`)

```cmd
.\SharpHound.exe -c All
.\SharpHound.exe -c All,GPOLocalGroup --zipfilename output.zip
.\SharpHound.exe -c DCOnly
.\SharpHound.exe --CollectionMethod Session --Loop --Loopduration 05:00:00

# From non-domain-joined machine
runas /netonly /user:DOMAIN\User1 cmd.exe
SharpHound.exe -d domain.local

# SOAPHound (uses ADWS instead of LDAP)
SOAPHound.exe --showstats -c c:\temp\cache.txt
SOAPHound.exe -c c:\temp\cache.txt --bhdump -o c:\temp\bloodhound-output
```

### Linux (`bloodhound-python`)

```bash
bloodhound-python -d domain.local -u user -p pass -c All -ns <DC_IP> -o ./output/
bloodhound-python -d domain.local -u user -p pass -c All --zip -ns <DC_IP>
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

## Useful Neo4j Queries

```cypher
# AS-REP Roastable
MATCH (u:User {dontrepreauth:true}) RETURN u

# Kerberoastable
MATCH (u:User {hasspn:true}) RETURN u

# Shortest path from Kerberoastable user
MATCH (u:User {hasspn:true}), (c:Computer), p=shortestPath((u)-[*1..]->(c)) RETURN p

# Unconstrained Delegation computers
MATCH (c:Computer {unconstraineddelegation:true}) RETURN c

# LAPS enabled
MATCH (c:Computer {haslaps:true}) RETURN c

# Potential SQL Admins
MATCH p=(u:User)-[:SQLAdmin]->(c:Computer) RETURN p
```
