# AD ACL Abuse

Active Directory Access Control Lists (ACLs) define which principals can read or modify directory objects. Misconfigured permissions (`GenericWrite`, `GenericAll`, `WriteDACL`, `WriteOwner`, `ForceChangePassword`, `AddMember`) allow privilege escalation and lateral movement.

## Enumerate Writable Objects

Use [BloodyAD](bloodyad.md) to find objects your current account can modify:

```bash
bloodyAD --host <DC_IP> -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' \
  get writable --detail
```

## Common ACL Abuse Paths

| Permission | Abuse Path | Canonical Reference |
|---|---|---|
| `GenericWrite` / `GenericAll` on Computer | Configure Resource-Based Constrained Delegation (RBCD) | [Resource-Based Constrained Delegation (RBCD)](delegation-rbcd.md) |
| `GenericWrite` / `GenericAll` on User | Set SPN for `targetedKerberoast` | [Kerberoasting](kerberoasting.md) |
| `WriteDACL` / `WriteOwner` | Grant yourself `GenericAll` or `DCSync` rights | [BloodyAD](bloodyad.md) |
| `ForceChangePassword` | Reset target user's password without knowing current | [BloodyAD](bloodyad.md) |
| `AddMember` | Add controlled account to a privileged group | [BloodyAD](bloodyad.md) |

> For tool-specific LDAP/SAMR syntax, see [BloodyAD](bloodyad.md). For the complete RBCD technical walkthrough (including `impacket-getST` and cleanup), see [Resource-Based Constrained Delegation (RBCD)](delegation-rbcd.md).
