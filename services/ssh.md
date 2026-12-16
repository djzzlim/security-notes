# SSH

Back to [Services](README.md) | Related: [WinRM](winrm.md) | [SMB](smb.md)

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

## Notes

* Confirm the login user and host before running commands.
* Prefer a single command over an interactive shell when it proves the same point.
* Record the authentication method, key fingerprint if relevant, and command output.
* Remove any uploaded files during cleanup where authorized.
