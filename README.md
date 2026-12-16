# Security Notes

Public working notes on offensive security, penetration testing, and the defensive lessons that come out of both.

> **Public notebook:** These pages are published openly. Do not add lab flags, passwords, API keys, client data, internal hostnames, or details from an active assessment. Use placeholders such as `<TARGET_IP>`, `<USERNAME>`, and `<REDACTED>`.

## What's here

| Section | Purpose |
|---|---|
| [Methodology](methodology/README.md) | Repeatable engagement workflow |
| [Scanning](scanning/README.md) | Reconnaissance, port scanning, and service discovery |
| [Services](services/README.md) | SMB, LDAP, NFS, HTTP, and NetExec reference |
| [Active Directory](ad/README.md) | Access-based AD methodology, enumeration, and tools |
| [Initial Attacks](initial-attacks/README.md) | AS-REP roasting, Kerberoasting, and password spraying |
| [Privileges and Groups](privs-and-groups/README.md) | Directory permissions and UAC abuse |
| [Lateral Movement](lateral/README.md) | Pass-the-Hash and remote management |
| [Windows PrivEsc](windows-privesc/README.md) | Local Windows privilege-escalation checks |
| [Linux PrivEsc](linux-privesc/README.md) | Local Linux privilege-escalation checks |
| [Password Cracking](password-cracking/README.md) | Kerberos and NTLM cracking |
| [Forwarding](forwarding/README.md) | SSH, Chisel, and Ligolo-ng pivoting |
| [Persistence](persistence/README.md) | Authorized persistence and cleanup tracking |
| [Lab Notes](lab-notes/README.md) | Sanitized lessons from labs and practice environments |

## Start here

* [How to Use These Notes](start-here/how-to-use-these-notes.md) - conventions, links, and the public-content rule
* [Note Template](start-here/note-template.md) - a reusable structure for new pages

## Scope

These notes are for authorized security testing, lab work, and defensive research. They are not a substitute for written authorization or engagement-specific scoping.

## Writing rule

Every page should be useful to a future reader without exposing anything sensitive. Prefer methodology, commands, reasoning, and lessons over raw target data.

#Security #Notes #OffensiveSecurity #PenetrationTesting
