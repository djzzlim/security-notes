# Remote Management

Back to [Lateral Movement](README.md) | Related: [WinRM](../services/winrm.md) | [SMB](../services/smb.md) | [SSH](../services/ssh.md)

Use the least invasive remote-management path that proves access.

## WinRM

```bash
nxc winrm <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
nxc winrm <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -x 'whoami'
nxc winrm <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -X 'Get-Process'
```

## SMB Command Execution

```bash
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -x 'whoami'
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -X 'Get-Process'
```

## RDP and SSH

```bash
nxc rdp <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
nxc ssh <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
```

## Notes

* Confirm administrative access before attempting execution.
* Prefer a single command over an interactive shell when it answers the question.
* Record the command and output for evidence.
* Remove uploaded files and other changes where authorized.
