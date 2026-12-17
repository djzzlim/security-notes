# BloodHound Cypher Queries

> Parent page: [BloodHound & SharpHound](bloodhound.md)

Complete Cypher query reference for **BloodHound CE (v9.10+)** covering enumeration, ACL abuse, Kerberos/delegation, ADCS, trusts, GPOs, lateral movement, privilege escalation, persistence, and detection.

> **Compatibility Notes (BloodHound CE):**
> - All queries use `RETURN` on nodes or paths (`p`) for GUI graph rendering (property-only returns do not render in the Cypher graph).
> - Unsupported in BloodHound CE: `GROUP BY` (use `WITH`), `UNION` / `UNION ALL`, `#` comments (use `//`), `datetime.now` (use `datetime().epochseconds`), `CASE`, `MERGE`, `FOREACH`, `REDUCE`, list comprehensions, and `CALL`.
> - Always bound recursive paths (`[*1..10]`) to avoid hitting the execution state budget.
> - String matching is case-sensitive — AD names in BloodHound CE are uppercase (e.g., `'DOMAIN ADMINS@<DOMAIN>'`).

---

## 1. Cypher Query Fundamentals

### Quick Syntax Primer

```cypher
// Basic node matching — RETURN the node, not its properties
MATCH (u:User) RETURN u

// Relationship traversal — return path for full graph rendering
MATCH p=(u:User)-[r:MemberOf]->(g:Group) RETURN p

// With conditions
MATCH (u:User) WHERE u.name CONTAINS 'ADMIN' RETURN u

// Multi-hop paths — always bound the depth
MATCH p=(u:User)-[*1..5]->(c:Computer) RETURN p

// Counting — returns scalar, not graph (use for quick checks only)
MATCH (u:User) RETURN count(u)

// Aggregation — GROUP BY is NOT supported, use WITH
MATCH (g:Group)<-[:MemberOf]-(u:User)
WITH g, count(u) AS num_members
RETURN g, num_members
ORDER BY num_members DESC

// UNION is NOT supported — run as two separate queries
```

### Node Types & Edge Labels (BloodHound CE)

| Category | Labels |
|---|---|
| **Nodes** | `User`, `Computer`, `Group`, `Domain`, `OU`, `GPO`, `CertTemplate`, `EnterpriseCA`, `NTAuthStore`, `RootCA`, `Tag_Tier_Zero` (combine `n:User:Tag_Tier_Zero`), `AZUser`, `AZGroup`, `AZTenant` |
| **Edges** | `MemberOf`, `HasSession`, `AdminTo`, `CanRDP`, `CanPSRemote`, `GenericAll`, `GenericWrite`, `WriteDACL`, `WriteOwner`, `AllExtendedRights`, `AddMember`, `AddSelf`, `ForceChangePassword`, `ReadLAPSPassword`, `GetChanges`, `GetChangesAll`, `TrustedBy`, `Enroll`, `GPLink`, `Contains`, `DCFor`, `AllowedToDelegate`, `AddKeyCredentialLink`, `Owns` |

---

## 2. User Enumeration & Analysis

```cypher
// 2.1 Find All Users
MATCH (u:User)
RETURN u
ORDER BY u.name

// 2.2 Find Active Users (Enabled)
MATCH (u:User {enabled: true})
RETURN u
ORDER BY u.lastlogontimestamp DESC

// 2.3 Find Disabled Users
MATCH (u:User {enabled: false})
RETURN u
ORDER BY u.name

// 2.4 Find Users with Password Never Expires
MATCH (u:User {pwdneverexpires: true, enabled: true})
RETURN u
ORDER BY u.name

// 2.5 Find Service Accounts (SPN Present)
MATCH (u:User {hasspn: true})
RETURN u
ORDER BY u.name

// 2.6 Find Admin Count Users (High Privilege)
MATCH (u:User {admincount: true})
RETURN u
ORDER BY u.name

// 2.7 Find Users with Admin Privileges (Top 20)
MATCH (u:User)-[:AdminTo]->(c:Computer)
WITH u, count(c) AS num_computers
ORDER BY num_computers DESC
LIMIT 20
MATCH (u)-[:AdminTo]->(c:Computer)
RETURN u, c

// 2.8 Find Users Logged In to Multiple Computers
MATCH (u:User)-[:HasSession]->(c:Computer)
WITH u, count(c) AS num_sessions
WHERE num_sessions > 1
ORDER BY num_sessions DESC
LIMIT 20
MATCH (u)-[:HasSession]->(c:Computer)
RETURN u, c

// 2.9 Find Users Never Logged In (No Active Session)
MATCH (u:User {enabled: true})
WHERE NOT (u)-[:HasSession]->(:Computer)
RETURN u
ORDER BY u.name

// 2.10 Find Users in Sensitive Groups
MATCH p=(u:User)-[:MemberOf]->(g:Group)
WHERE g.name IN ['DOMAIN ADMINS@<DOMAIN>', 'ENTERPRISE ADMINS@<DOMAIN>',
                  'SCHEMA ADMINS@<DOMAIN>']
RETURN p

// 2.11 Find Kerberoastable Users
MATCH (u:User {hasspn: true, enabled: true})
RETURN u
ORDER BY u.name

// 2.12 Find Users with Multiple ACL Rights
MATCH (u:User)-[r:GenericAll|GenericWrite|WriteDACL|AddMember]->(t)
WITH u, count(r) AS num_acls
WHERE num_acls >= 2
ORDER BY num_acls DESC
LIMIT 20
MATCH (u)-[r:GenericAll|GenericWrite|WriteDACL|AddMember]->(t)
RETURN u, r, t
```

---

## 3. Computer / Host Enumeration

```cypher
// 3.1 Find All Computers
MATCH (c:Computer)
RETURN c
ORDER BY c.name

// 3.2 Find Enabled Computers
MATCH (c:Computer {enabled: true})
RETURN c
ORDER BY c.name

// 3.3 Find Domain Controllers
MATCH p=(c:Computer)-[:DCFor]->(d:Domain)
RETURN p

// 3.4 Find Computers with LAPS Enabled
MATCH (c:Computer {haslaps: true})
RETURN c
ORDER BY c.name

// 3.5 Find Computers with Unconstrained Delegation
MATCH (c:Computer {unconstraineddelegation: true})
RETURN c
ORDER BY c.name

// 3.6 Find Computers with Most Local Admins
MATCH (u:User)-[:AdminTo]->(c:Computer)
WITH c, count(u) AS num_admins
ORDER BY num_admins DESC
LIMIT 20
MATCH (u:User)-[:AdminTo]->(c)
RETURN u, c

// 3.7 Find Computers with Active Sessions
MATCH (u:User)-[:HasSession]->(c:Computer)
WITH c, count(u) AS num_sessions
ORDER BY num_sessions DESC
LIMIT 20
MATCH (u:User)-[:HasSession]->(c)
RETURN u, c

// 3.8 Find Vulnerable / Legacy Windows Versions
MATCH (c:Computer {enabled: true})
WHERE c.operatingsystem CONTAINS 'Windows 7'
   OR c.operatingsystem CONTAINS 'Server 2003'
   OR c.operatingsystem CONTAINS 'Server 2008'
RETURN c
ORDER BY c.operatingsystem

// 3.9 Find Computers Accessible via RDP
MATCH p=(u:User)-[:CanRDP]->(c:Computer {enabled: true})
RETURN p
LIMIT 50

// 3.10 Find High-Value Targets (Multiple Admins >= 3)
MATCH (u:User)-[:AdminTo]->(c:Computer {enabled: true})
WITH c, count(u) AS admin_count
WHERE admin_count >= 3
ORDER BY admin_count DESC
LIMIT 20
MATCH (u:User)-[:AdminTo]->(c)
RETURN u, c
```

---

## 4. Group & Membership Analysis

```cypher
// 4.1 Find All Groups
MATCH (g:Group)
RETURN g
ORDER BY g.name

// 4.2 Find Groups with Most Members
MATCH (u:User)-[:MemberOf]->(g:Group)
WITH g, count(u) AS num_members
ORDER BY num_members DESC
LIMIT 20
MATCH (u:User)-[:MemberOf]->(g)
RETURN u, g

// 4.3 Find Group Nesting (Groups in Groups)
MATCH p=(child:Group)-[:MemberOf]->(parent:Group)
RETURN p
ORDER BY parent.name

// 4.4 Find Computers in Domain Computers Group
MATCH p=(c:Computer)-[:MemberOf]->(g:Group)
WHERE g.name STARTS WITH 'DOMAIN COMPUTERS@'
RETURN p

// 4.5 Find Admin Groups
MATCH (g:Group)
WHERE toLower(g.name) CONTAINS 'admin'
RETURN g
ORDER BY g.name

// 4.6 Find Members of Domain Admins
MATCH p=(u:User)-[:MemberOf]->(g:Group)
WHERE g.name STARTS WITH 'DOMAIN ADMINS@'
RETURN p

// 4.7 Find Service Groups
MATCH (g:Group)
WHERE toLower(g.name) CONTAINS 'svc'
   OR toLower(g.name) CONTAINS 'service'
RETURN g
ORDER BY g.name

// 4.8 Find Users with Multiple High-Priv Group Memberships
MATCH (u:User)-[:MemberOf]->(g:Group)
WHERE g.name IN ['DOMAIN ADMINS@<DOMAIN>', 'ENTERPRISE ADMINS@<DOMAIN>',
                  'SCHEMA ADMINS@<DOMAIN>']
WITH u, collect(g.name) AS groups
WHERE size(groups) > 1
MATCH p=(u)-[:MemberOf]->(g:Group)
WHERE g.name IN ['DOMAIN ADMINS@<DOMAIN>', 'ENTERPRISE ADMINS@<DOMAIN>',
                  'SCHEMA ADMINS@<DOMAIN>']
RETURN p
```

---

## 5. ACL Abuse Queries

```cypher
// 5.1 Find All ACL Relationships
MATCH p=(n)-[r:AllExtendedRights|GenericAll|GenericWrite|WriteDACL|WriteOwner|
  AddMember|ForceChangePassword|ReadLAPSPassword|GetChanges|GetChangesAll]->(m)
RETURN p
LIMIT 100

// 5.2 Find GenericAll Rights
MATCH p=(n:User|Computer|Group)-[r:GenericAll]->(m:User|Computer|Group|Domain)
RETURN p
LIMIT 50

// 5.3 Find GenericWrite Rights
MATCH p=(n:User|Computer|Group)-[r:GenericWrite]->(m:User|Computer|Group)
RETURN p
LIMIT 50

// 5.4 Find WriteDACL on Domain
MATCH p=(n:User|Computer|Group)-[r:WriteDACL]->(d:Domain)
RETURN p

// 5.5 Find AddMember Rights
MATCH p=(n:User|Computer)-[r:AddMember]->(g:Group)
RETURN p
LIMIT 50

// 5.6 Find ForceChangePassword Rights
MATCH p=(n:User|Computer)-[r:ForceChangePassword]->(u:User)
RETURN p
LIMIT 50

// 5.7 Find ReadLAPSPassword Rights
MATCH p=(n:User|Computer)-[r:ReadLAPSPassword]->(c:Computer)
RETURN p
LIMIT 50

// 5.8 Find DCSync Rights
MATCH p=(n:User|Computer)-[r:GetChanges|GetChangesAll]->(d:Domain)
RETURN p

// 5.9 Find Shadow Credentials Rights
MATCH p=(n:User|Computer)-[r:AddKeyCredentialLink]->(m:User|Computer)
RETURN p
LIMIT 50

// 5.10 Find ACL Rights on Specific User
MATCH p=(n)-[r:GenericAll|GenericWrite|WriteDACL|AddMember|ForceChangePassword]->
  (u:User {name: '<TARGET_USER>@<DOMAIN>'})
RETURN p

// 5.11 Find AllExtendedRights
MATCH p=(n:User|Computer|Group)-[r:AllExtendedRights]->(m)
RETURN p
LIMIT 50

// 5.12 Find Principals with Multiple ACLs
MATCH (n:User|Computer|Group)-[r:GenericAll|GenericWrite|WriteDACL]->(m)
WITH n, count(r) AS acl_count
WHERE acl_count >= 2
ORDER BY acl_count DESC
MATCH p=(n)-[r:GenericAll|GenericWrite|WriteDACL]->(m)
RETURN p
LIMIT 50
```

---

## 6. Kerberos & Delegation Queries

```cypher
// 6.1 Find All Kerberoastable Users
MATCH (u:User {hasspn: true, enabled: true})
RETURN u
ORDER BY u.name

// 6.2 Find Computers with Unconstrained Delegation
MATCH (c:Computer {unconstraineddelegation: true, enabled: true})
RETURN c
ORDER BY c.name

// 6.3 Find Constrained Delegation Paths
MATCH p=(u:User)-[r:AllowedToDelegate]->(target)
RETURN p
LIMIT 50

// 6.4 Find Trusted-To-Auth-For-Delegation Accounts
MATCH (u:User {trustedtoauth: true, enabled: true})
RETURN u
ORDER BY u.name

// 6.5 Find S4U2Proxy Candidates (SPN + TrustedToAuth)
MATCH (u:User {trustedtoauth: true, enabled: true, hasspn: true})
RETURN u
ORDER BY u.name

// 6.6 Find AS-REP Roastable Users
MATCH (u:User {dontreqpreauth: true, enabled: true})
RETURN u
ORDER BY u.name

// 6.7 Find Service Accounts with Any Delegation
MATCH (u:User {hasspn: true, enabled: true})
WHERE u.unconstraineddelegation = true OR u.trustedtoauth = true
RETURN u
ORDER BY u.name

// 6.8 Find Kerberoastable Domain Admins
MATCH p=(u:User {hasspn: true, enabled: true})-[:MemberOf]->
  (g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})
RETURN p
```

---

## 7. Certificate Services (ADCS) Queries

```cypher
// 7.1 Find All Certificate Templates
MATCH (ct:CertTemplate)
RETURN ct
ORDER BY ct.name

// 7.2 Find Users Able to Enroll
MATCH p=(u:User)-[r:Enroll]->(ct:CertTemplate)
RETURN p
LIMIT 50

// 7.3 Find Templates Without Manager Approval
MATCH (ct:CertTemplate {requiresmanagerapproval: false})
RETURN ct
ORDER BY ct.name

// 7.4 Find High-Risk Templates (Most Enrollable)
MATCH (u:User)-[:Enroll]->(ct:CertTemplate {requiresmanagerapproval: false})
WITH ct, count(u) AS num_users
ORDER BY num_users DESC
LIMIT 10
MATCH p=(u:User)-[:Enroll]->(ct)
RETURN p

// 7.5 Find Enterprise CAs
MATCH (ca:EnterpriseCA)
RETURN ca

// 7.6 Note: Use BloodHound CE Saved Queries -> ADCS section for built-in ESC1-ESC8 queries
```

---

## 8. Trust & Domain Queries

```cypher
// 8.1 Find All Domain Trusts
MATCH p=(d1:Domain)-[r:TrustedBy]->(d2:Domain)
RETURN p

// 8.2 Find External Trusts
MATCH p=(d1:Domain)-[r:TrustedBy]->(d2:Domain)
WHERE r.trusttype = 'External'
RETURN p

// 8.3 Find Transitive Trusts
MATCH p=(d1:Domain)-[r:TrustedBy]->(d2:Domain)
WHERE r.transitive = true
RETURN p

// 8.4 Find Trust Paths Between Domains
MATCH p=(d1:Domain {name: '<DOMAIN_1>'})-[*1..5]-(d2:Domain {name: '<DOMAIN_2>'})
RETURN p
```

---

## 9. GPO & Container Queries

```cypher
// 9.1 Find All GPOs
MATCH (g:GPO)
RETURN g
ORDER BY g.name

// 9.2 Find GPOs Linked to OUs
MATCH p=(g:GPO)-[r:GPLink]->(ou:OU)
RETURN p
ORDER BY g.name

// 9.3 Find Computers Affected by GPO
MATCH p=(g:GPO)-[:GPLink]->(:OU)-[:Contains]->(c:Computer)
RETURN p
LIMIT 50

// 9.4 Find GPOs with Write Access
MATCH p=(n:User|Computer|Group)-[r:GenericAll|GenericWrite|WriteDACL]->(g:GPO)
RETURN p
LIMIT 50

// 9.5 Find High-Impact GPOs (>= 5 Computers)
MATCH (g:GPO)-[:GPLink]->(:OU)-[:Contains]->(c:Computer)
WITH g, count(c) AS num_computers
WHERE num_computers >= 5
ORDER BY num_computers DESC
MATCH p=(g)-[:GPLink]->(:OU)-[:Contains]->(c:Computer)
RETURN p
LIMIT 100
```

---

## 10. Attack Path & Exploitation Queries

```cypher
// 10.1 Shortest Path to Domain Admin
MATCH p=shortestPath((u:User {name: '<USERNAME>@<DOMAIN>'})-[*1..15]->
  (g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'}))
RETURN p

// 10.2 All Short Paths to Domain Admin
MATCH p=(u:User {name: '<USERNAME>@<DOMAIN>'})-[*1..5]->
  (g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})
RETURN p
LIMIT 10

// 10.3 Shortest Path from Any User to DA
MATCH p=shortestPath((u:User {enabled: true})-[*1..10]->
  (g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'}))
WHERE NOT u.name STARTS WITH 'DOMAIN ADMINS'
RETURN p
LIMIT 10

// 10.4 Find Derivative Local Admin
MATCH p=(u:User)-[:MemberOf]->(g:Group)-[:AdminTo]->(c:Computer)
RETURN p
LIMIT 50

// 10.5 Find Kerberoastable Admins to Computers
MATCH p=(u:User {hasspn: true, enabled: true})-[:AdminTo]->(c:Computer {enabled: true})
RETURN p
LIMIT 50

// 10.6 Find ACL Chains to Domain
MATCH p=shortestPath((u:User)-[*1..10]->(d:Domain))
WHERE all(rel IN relationships(p) WHERE type(rel) IN
  ['GenericAll', 'GenericWrite', 'WriteDACL', 'MemberOf', 'AddMember'])
RETURN p
LIMIT 5

// 10.7 Find Session on Admin Computer
MATCH (u:User)-[:HasSession]->(c:Computer {enabled: true})
MATCH p=(admin:User)-[:AdminTo]->(c)
RETURN p
LIMIT 20

// 10.8 Find Multi-Hop ACL Abuse
MATCH p=(u:User)-[:GenericAll|GenericWrite|WriteDACL]->
  (intermediary:User|Computer|Group)-[:GenericAll|GenericWrite|WriteDACL]->
  (target:User|Computer|Domain)
RETURN p
LIMIT 10

// 10.9 Find DCSync Capable Accounts (BOTH GetChanges AND GetChangesAll)
MATCH (n:User|Computer)-[:GetChanges]->(d:Domain)
MATCH (n)-[:GetChangesAll]->(d)
MATCH p=(n)-[:GetChanges|GetChangesAll]->(d)
RETURN p

// 10.10 Find Tier Zero Objects
MATCH (n:Tag_Tier_Zero)
RETURN n
```

---

## 11. Lateral Movement Chains

```cypher
// 11.1 Local Admin Lateral Movement
MATCH p=(c1:Computer)<-[:AdminTo]-(u:User)-[:AdminTo]->(c2:Computer)
WHERE c1 <> c2
RETURN p
LIMIT 20

// 11.2 Session-Based Lateral Movement
MATCH p=(u:User)-[:HasSession]->(c:Computer {enabled: true})
RETURN p
LIMIT 50

// 11.3 RDP-Based Movement
MATCH p=(u:User)-[:CanRDP]->(c:Computer {enabled: true})
RETURN p
LIMIT 50

// 11.4 Chained Admin Access
MATCH p=(c1:Computer)<-[:AdminTo]-(u1:User)<-[:AdminTo]-(admin:User)-[:AdminTo]->(c2:Computer)
WHERE c1 <> c2
RETURN p
LIMIT 20

// 11.5 Session Stealing Path
MATCH (u:User)-[:HasSession]->(c1:Computer)
MATCH p=(admin:User)-[:AdminTo]->(c1)-[:AdminTo]->(c2:Computer)
WHERE c1 <> c2
RETURN p
LIMIT 20

// 11.6 Unconstrained Delegation Sessions
MATCH p=(u:User)-[:HasSession]->(c:Computer {unconstraineddelegation: true})
RETURN p
LIMIT 20
```

---

## 12. Privilege Escalation Paths

```cypher
// 12.1 Shortest Escalation to DA
MATCH p=shortestPath((u:User {name: '<USERNAME>@<DOMAIN>'})-[*1..20]->
  (da:Group {name: 'DOMAIN ADMINS@<DOMAIN>'}))
RETURN p

// 12.2 Group Nesting Escalation
MATCH p=(u:User)-[:MemberOf]->(:Group)-[:MemberOf]->(:Group)-[:MemberOf]->
  (da:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})
RETURN p

// 12.3 ACL Chain Escalation
MATCH p=(u:User)-[r:GenericAll|GenericWrite|WriteDACL]->(target)
WHERE target:Group OR target:Domain
RETURN p
LIMIT 10

// 12.4 Local Admin to DA
MATCH (u:User)-[:AdminTo]->(c:Computer)<-[:AdminTo]-(da:User)
MATCH p=(da)-[:MemberOf]->(g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})
RETURN p
LIMIT 10

// 12.5 Kerberoastable DA Members
MATCH p=(u:User {hasspn: true})-[:MemberOf]->
  (g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})
RETURN p

// 12.6 Constrained Delegation Escalation
MATCH p=(u:User {hasspn: true, trustedtoauth: true})-[:AllowedToDelegate]->(target)
RETURN p

// 12.7 RBCD Escalation Candidates
MATCH (c:Computer)
WHERE c.allowedtoactnobehalfofotheridentity IS NOT NULL
RETURN c

// 12.8 Shadow Credentials Attack Paths
MATCH p=(attacker:User)-[r:AddKeyCredentialLink]->(victim:User|Computer)
RETURN p

// 12.9 Certificate Abuse ESC Path
MATCH p=(u:User)-[:Enroll]->(ct:CertTemplate {requiresmanagerapproval: false})
RETURN p
LIMIT 20

// 12.10 Password Reset Attack Paths
MATCH p=(attacker:User)-[r:ForceChangePassword]->(victim:User)
RETURN p
```

---

## 13. Persistence & Backdoor Queries

```cypher
// 13.1 Find WriteDACL on Domain
MATCH p=(u:User)-[r:WriteDACL]->(d:Domain)
RETURN p

// 13.2 Find DCSync Enabled Accounts
MATCH p=(u:User)-[r:GetChanges|GetChangesAll]->(d:Domain)
RETURN p

// 13.3 Find Empty Suspicious Groups
MATCH (g:Group)
WHERE NOT (g)<-[:MemberOf]-(:User)
  AND (toLower(g.name) CONTAINS 'backup' OR toLower(g.name) CONTAINS 'temp')
RETURN g

// 13.4 Find Password-Never-Expires Accounts
MATCH (u:User {pwdneverexpires: true, enabled: true})
RETURN u
ORDER BY u.name

// 13.5 Find High-Priv Persistence Points
MATCH (u:User {admincount: true})-[r:GenericAll|GenericWrite|WriteDACL|GetChanges]->(t)
WITH u, count(r) AS num_vectors
WHERE num_vectors >= 2
ORDER BY num_vectors DESC
MATCH p=(u)-[r:GenericAll|GenericWrite|WriteDACL|GetChanges]->(t)
RETURN p
LIMIT 50

// 13.6 Find GPO Persistence Points
MATCH p=(u:User)-[r:GenericAll|GenericWrite|WriteDACL]->(g:GPO)
RETURN p

// 13.7 Find Accounts with Password Reset Rights
MATCH p=(u:User)-[r:ForceChangePassword]->(target:User)
RETURN p

// 13.8 Find All Persistence Vectors per User
MATCH (u:User)-[r:GenericAll|GenericWrite|WriteDACL|GetChanges]->(t)
WITH u, count(r) AS num_vectors
ORDER BY num_vectors DESC
LIMIT 20
MATCH p=(u)-[r:GenericAll|GenericWrite|WriteDACL|GetChanges]->(t)
RETURN p
```

---

## 14. Detection & Incident Response Queries

```cypher
// 14.1 Find Newly Created Users
MATCH (u:User)
WHERE u.whencreated IS NOT NULL
RETURN u
ORDER BY u.whencreated DESC
LIMIT 20

// 14.2 Find Recently Added Domain Admins
MATCH p=(u:User)-[:MemberOf]->(g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})
RETURN p
ORDER BY u.whencreated DESC

// 14.3 Find Suspicious Local Admins (Non-DA)
MATCH (u:User)-[:AdminTo]->(c:Computer)
WHERE NOT (u)-[:MemberOf]->(:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})
  AND NOT u.admincount = true
MATCH p=(u)-[:AdminTo]->(c)
RETURN p
LIMIT 30

// 14.4 Find Disabled Accounts with Privileges
MATCH p=(u:User {enabled: false})-[r:AdminTo|GenericAll|WriteDACL]->(t)
RETURN p
LIMIT 50

// 14.5 Find Over-Privileged Service Accounts
MATCH p=(u:User {hasspn: true})-[r:GenericAll|GenericWrite|WriteDACL|GetChanges]->(t)
RETURN p
LIMIT 50

// 14.6 Find Stale Accounts with Persistent Access (epoch seconds in BH CE)
MATCH (u:User {enabled: true})
WHERE (u.pwdneverexpires = true)
  AND (u.lastlogontimestamp IS NULL
       OR u.lastlogontimestamp < datetime().epochseconds - (30 * 86400))
  AND u.admincount = false
RETURN u
ORDER BY u.name

// 14.7 Find Users with Sessions on Domain Controllers
MATCH p=(u:User)-[:HasSession]->(c:Computer)-[:DCFor]->(:Domain)
RETURN p
LIMIT 20
```

---

## 15. Advanced Hunting & Custom Scenarios

```cypher
// 15.1 Find Shadow Admin Accounts
MATCH p=(u:User {admincount: false})-[r:GenericAll|GenericWrite|WriteDACL]->
  (sensitive:Group|Domain)
RETURN p
ORDER BY u.name

// 15.2 Find Single-Admin Computers (Ransomware Vectors)
MATCH (g:GPO)-[:GPLink]->(:OU)-[:Contains]->(c:Computer {enabled: true})
MATCH (admin:User)-[:AdminTo]->(c)
WITH c, count(admin) AS num_admins
WHERE num_admins = 1
MATCH p=(admin:User)-[:AdminTo]->(c)
RETURN p

// 15.3 Find Server Admin Paths (Exfil Vectors)
MATCH p=(u:User)-[r:AdminTo|CanRDP]->(c:Computer)
WHERE c.operatingsystem CONTAINS 'Windows Server'
RETURN p
LIMIT 20

// 15.4 Find Golden Ticket Targets (DC Admins)
MATCH p=(admin:User)-[:AdminTo]->(dc:Computer)-[:DCFor]->(d:Domain)
RETURN p
ORDER BY d.name

// 15.5 Full Attack Chain: User -> Computer -> DA
MATCH (u:User {name: '<COMPROMISED_USER>@<DOMAIN>'})-[:AdminTo]->(c:Computer)
MATCH (c)<-[:AdminTo]-(da:User)-[:MemberOf]->(g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})
MATCH p=(da)-[:MemberOf]->(g)
RETURN p

// 15.6 Find Tier Zero Objects
MATCH (n:Tag_Tier_Zero)
RETURN n

// 15.7 Find Tier Zero Users Specifically
MATCH (n:User:Tag_Tier_Zero)
RETURN n
```

---

## Quick Reference Cheat Sheet

| Goal | Query Section |
|---|---|
| Shortest path to DA | `10.1` |
| All Kerberoastable users | `6.1` |
| All AS-REP Roastable users | `6.6` |
| `GenericAll` / `GenericWrite` rights | `5.2` / `5.3` |
| `WriteDACL` on domain | `5.4` |
| DCSync rights | `5.8` / `10.9` |
| Unconstrained delegation | `3.5` / `6.2` |
| Constrained delegation | `6.3` |
| LAPS readable accounts | `5.7` |
| Shadow credentials | `5.9` |
| ADCS ESC paths | `7.3` / `7.4` |
| Tier Zero objects | `10.10` / `15.6` |

### Quick Wins Checklist

- [ ] Kerberoastable service accounts (`6.1`)
- [ ] AS-REP Roastable accounts (`6.6`)
- [ ] Computers with unconstrained delegation (`3.5`)
- [ ] `GenericAll` rights on users/groups (`5.2`)
- [ ] `AddMember` rights on privileged groups (`5.5`)
- [ ] `ForceChangePassword` on privileged users (`5.6`)
- [ ] `WriteDACL` on domain object (`5.4`)
- [ ] Shadow credential rights (`5.9`)
- [ ] Certificate template ESC misconfigurations (`7.3`)

### Integration Tips

- Run queries in BloodHound CE GUI with `RETURN node/path` for graph rendering; click any node to inspect properties in the right panel.
- Use `LIMIT` on large environments to avoid GUI freezes, and bound recursive depths (`[*1..10]`).
- Use `shortestPath` for quick wins and `allShortestPaths` for full attack-path coverage.
