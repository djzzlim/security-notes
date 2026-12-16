# Windows PrivEsc Checklist

Back to [Windows PrivEsc](README.md)

## Identity and Host

```powershell
whoami
whoami /all
hostname
systeminfo
```

```powershell
net user
net localgroup
net localgroup administrators
```

## Services

```powershell
sc query state= all
wmic service get name,displayname,pathname,startmode
```

Review:

* Unquoted service paths
* Writable service binaries
* Weak service permissions
* Weak registry permissions
* Service accounts with excessive privileges

## Scheduled Tasks and Autoruns

```powershell
schtasks /query /fo LIST /v
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
```

Look for writable scripts, binaries, or task definitions.

## Credentials and Secrets

```powershell
cmdkey /list
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
```

Use [SMB credential extraction](../services/smb.md#credential-harvesting) only with authorization.

## Patch Level

```powershell
wmic qfe get HotFixID,InstalledOn
systeminfo
```

Correlate missing patches with the Windows build and exposed services. Do not run a kernel exploit without confirming the target is vulnerable.

## Automation

Common options include WinPEAS, PowerUp, and Seatbelt. Treat automated output as leads, not findings.

## Notes

* Record the original state before changing a service, task, or permission.
* Prefer a reversible test.
* Clean up uploaded binaries and configuration changes where authorized.
