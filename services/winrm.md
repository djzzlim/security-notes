# WinRM

Back to [Services](README.md) | Related: [SMB](smb.md) | [MSSQL](mssql.md) | [SSH](ssh.md)

WinRM usually listens on TCP 5985 for HTTP and TCP 5986 for HTTPS. A successful login does not always mean the account is allowed to execute commands remotely.

## NetExec Authentication and Execution

```bash
nxc winrm <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
nxc winrm <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -x 'whoami'
nxc winrm <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -X 'Get-Process'
```

Pass-the-Hash:

```bash
nxc winrm <TARGET_IP> -u '<USERNAME>' -H '<NT_HASH>'
```

See [Remote Management](../lateral/remote-management.md) for more execution paths.

## Notes

* Confirm WinRM is enabled and the account has remote management permissions.
* Prefer a single command over an interactive shell when it answers the question.
* Record the command and output for evidence.
* Remove uploaded files and other changes during cleanup where authorized.
