# WinRM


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


## CrackMapExec & Evil-WinRM

```bash
crackmapexec winrm <TARGET_IP> -u "<USER>" -p "<PASS>"
evil-winrm -i <TARGET_IP> -u "<USER>" -p "<PASS>"
```

## Metasploit WinRM Modules

- `auxiliary/scanner/winrm/winrm_login` (set `PASSWORD` if required by newer Metasploit versions)
- `auxiliary/scanner/winrm/winrm_auth_methods` (check Basic / Negotiate)
- `auxiliary/scanner/winrm/winrm_cmd` (execute single command)
- `exploit/windows/winrm/winrm_script_exec` (set `FORCE_VBS true` for Meterpreter)
