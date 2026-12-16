# Services

Back to [Security Notes](../README.md)

Service-specific enumeration notes. Start with [Scanning](../scanning/README.md), then use the page for each open port.

| Page | Use |
|---|---|
| [SMB](smb.md) | Shares, files, users, RID cycling, credential extraction, and SMB vulnerability checks |
| [LDAP](ldap.md) | Directory binds, `ldapsearch` filters, attribute searches, and directory attack paths |
| [NFS](nfs.md) | Exports, mount permissions, and writable paths |
| [HTTP](http.md) | Web content discovery, authentication, and application checks |
| [MSSQL](mssql.md) | Authentication, queries, file operations, and command execution |
| [FTP](ftp.md) | Anonymous and authenticated listing, download, and upload checks |
| [SSH](ssh.md) | Authentication, key-based access, and command execution |
| [WinRM](winrm.md) | Authentication and remote PowerShell execution |

## NetExec Setup

[NetExec](https://github.com/Pennyw0rth/NetExec) is a protocol enumeration and exploitation toolkit. The `nxc` command replaces the older `crackmapexec` command. Protocol-specific commands live on the service pages.

### Installation

```bash
sudo apt install pipx git
pipx ensurepath
pipx install git+https://github.com/Pennyw0rth/NetExec
nxc --version
```

Verify the installation and protocol help:

```bash
nxc --help
nxc smb --help
```

### Core Syntax

```bash
nxc <PROTOCOL> <TARGET> -u '<USERNAME>' -p '<PASSWORD>' [OPTIONS]
```

Target formats:

```bash
nxc smb <TARGET_IP>              # Single host
nxc smb <TARGET_CIDR>            # CIDR range
nxc smb <TARGET_RANGE>           # Address range, for example 10.0.0.10-20
nxc smb <TARGETS_FILE>           # File containing targets
```

### Modules

Reference: [Cool Tools: NetExec (NXC) - Modules Deep Dive](https://raxis.com/blog/cool-tools-netexec-nxc-modules-deep-dive/)

Modules are protocol-specific extensions. SMB modules and LDAP modules are not interchangeable, so list modules for the protocol you are targeting.

```bash
nxc smb -L
nxc ldap -L
nxc smb -M <MODULE> --options
nxc ldap -M <MODULE> --options
```

Run a module with the normal authentication options:

```bash
nxc <PROTOCOL> <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M <MODULE>
```

Some modules accept additional options with `-o`:

```bash
nxc <PROTOCOL> <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M <MODULE> \
  -o OPTION=<VALUE>
```

### Authentication Basics

```bash
# Password
nxc <PROTOCOL> <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'

# Pass-the-Hash
nxc <PROTOCOL> <TARGET_IP> -u '<USERNAME>' -H '<NT_HASH>'

# Kerberos
nxc <PROTOCOL> <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -k

# Credential files
nxc <PROTOCOL> <TARGET_IP> -u <USERS_FILE> -p <PASSWORDS_FILE>
```

SMB also supports `--local-auth`, null sessions, and guest authentication. Those examples are on the [SMB](smb.md) page.

## Operational Notes

* Record the source, target, and permission used for every action.
* Check the password policy before spraying to reduce lockout risk.
* Prefer read-only enumeration before write or execution modules.
* Confirm module requirements and side effects with `nxc <PROTOCOL> -M <MODULE> --help`.
* Recheck `-L` after updating NetExec because modules are added, renamed, and consolidated often.
* Clean up uploaded files, shortcuts, and other changes when authorized.
* Do not publish credentials, hashes, or real target data in these notes.
