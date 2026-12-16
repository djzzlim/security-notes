# Reconnaissance

Back to [Scanning](README.md) | Related: [Methodology](../methodology/README.md)

## External Discovery

Start broad, then narrow:

* Resolve the primary domain and common subdomains
* Check certificate transparency and DNS history
* Identify public IP ranges and hosting providers
* Fingerprint exposed services
* Review public repositories, documents, and metadata
* Check breach and credential-exposure sources where authorized

Useful starting points:

```bash
whois <DOMAIN>
dig +short <DOMAIN>
dig +short MX <DOMAIN>
dig +short TXT <DOMAIN>
```

## Port and Service Discovery

```bash
nmap -Pn -sC -sV -oA scans/initial <TARGET_IP>
```

For a larger scope:

```bash
nmap -Pn -sS -p- --min-rate 1000 -oA scans/all-tcp <TARGET_IP>
```

Follow up on discovered services with targeted scripts rather than rerunning everything.

## Web Surface

```bash
curl -I http://<TARGET_IP>/
curl -I https://<TARGET_HOST>/
```

Look for:

* Redirects and hostname requirements
* Authentication portals and management interfaces
* Exposed API documentation
* Default pages and framework versions
* Unusual headers, cookies, and error messages

## Internal Reconnaissance

When working from an assumed-breach position:

* Identify the current user, groups, and privileges
* Map local network interfaces and routes
* Enumerate reachable hosts and services
* Check identity-provider integration and domain membership
* Look for shares, repositories, and configuration files

## SMB, LDAP, and NFS

```bash
nxc smb <TARGET_IP>
nxc ldap <TARGET_IP>
nxc nfs <TARGET_IP> --enum-shares
```

Use the protocol-specific pages in [Services](../services/README.md) for follow-up commands.

## Note-Taking

For each finding, record:

```text
Command:
Output:
Interpretation:
Next action:
```

The interpretation is more valuable than a raw terminal dump. Explain why the result matters.
