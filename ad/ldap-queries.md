# AD LDAP Search Queries

Raw LDAP filters, attribute queries, UAC bitmasks, and tool-specific syntax for Active Directory enumeration.

## LDAP Basics & Syntax

```text
(attribute=value)           # Exact match
(attribute=*)               # Attribute exists
(!(attribute=*))            # Attribute does NOT exist
(attribute=*partial*)       # Substring / wildcard match
(&(filter1)(filter2))       # AND
(|(filter1)(filter2))       # OR
(!(filter))                 # NOT
```

```bash
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' -s sub '(filter)' attr1 attr2
```

---

## Common Enumeration Filters

### Users

```text
# All users
(objectClass=user)

# Enabled users only (exclude ACCOUNTDISABLE 0x2)
(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))

# Users with description set
(&(objectClass=user)(description=*))

# Password never expires (0x10000)
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))

# Password not required (0x20)
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=32))

# AdminCount=1
(&(objectClass=user)(adminCount=1))

# SID History set
(&(objectClass=user)(sIDHistory=*))

# Recursive group membership (LDAP_MATCHING_RULE_IN_CHAIN)
(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=<DOMAIN>,DC=<TLD>))
```

### Kerberos & Delegation

```text
# Kerberoastable accounts (SPN set, not krbtgt, not disabled)
(&(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))

# AS-REP Roastable (DONT_REQUIRE_PREAUTH 0x400000)
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))

# Unconstrained Delegation (0x80000), excluding DCs
(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))(!(primaryGroupID=521)))

# Constrained Delegation / Protocol Transition (0x1000000)
(&(msDS-AllowedToDelegateTo=*)(userAccountControl:1.2.840.113556.1.4.803:=16777216))

# RBCD configured
(msDS-AllowedToActOnBehalfOfOtherIdentity=*)
```

### Computers, Trusts, LAPS, gMSA & ADCS

```text
# Domain Controllers / RODCs
(&(objectClass=computer)(primaryGroupID=516))
(&(objectClass=computer)(primaryGroupID=521))

# Domain trusts
(objectClass=trustedDomain)

# LAPS v1 / v2 passwords
(&(objectClass=computer)(ms-Mcs-AdmPwd=*))
(&(objectClass=computer)(msLAPS-Password=*))

# gMSA accounts
(objectClass=msDS-GroupManagedServiceAccount)

# ADCS Certificate Templates & CAs
(objectClass=pKICertificateTemplate)
(objectClass=pKIEnrollmentService)
```

---

## UAC Bitmask Reference

| Bit (Hex) | Decimal | Flag Name | Meaning |
|---|---|---|---|
| `0x2` | `2` | `ACCOUNTDISABLE` | Account disabled |
| `0x10` | `16` | `LOCKOUT` | Account locked out |
| `0x20` | `32` | `PASSWD_NOTREQD` | Password not required |
| `0x10000` | `65536` | `DONT_EXPIRE_PASSWORD` | Password never expires |
| `0x80000` | `524288` | `TRUSTED_FOR_DELEGATION` | Unconstrained delegation |
| `0x100000` | `1048576` | `NOT_DELEGATED` | Account cannot be delegated |
| `0x400000` | `4194304` | `DONT_REQUIRE_PREAUTH` | AS-REP Roastable |
| `0x1000000` | `16777216` | `TRUSTED_TO_AUTH_FOR_DELEGATION` | Protocol Transition (S4U2Self) |

## LDAP Matching Rules (OIDs)

| OID | Name | Usage |
|---|---|---|
| `1.2.840.113556.1.4.803` | `LDAP_MATCHING_RULE_BIT_AND` | Match if ALL specified bits are set |
| `1.2.840.113556.1.4.804` | `LDAP_MATCHING_RULE_BIT_OR` | Match if ANY specified bit is set |
| `1.2.840.113556.1.4.1941` | `LDAP_MATCHING_RULE_IN_CHAIN` | Recursive group membership traversal |
