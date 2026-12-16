# Port 111 (RPCBind) & Port 135 (RPC)

## Port 111 - RPCBind / NFS Enumeration

```bash
nmap -p 111 --script=nfs-ls,nfs-statfs,nfs-showmount <TARGET_IP>
rpcinfo -p <TARGET_IP>
```

## Port 135 / SMB - `rpcclient` Enumeration

### Null Session Check

```bash
rpcclient -U "" -N <TARGET_IP>
```

If it drops into `rpcclient $>`, anonymous/null session is allowed.

### Domain Users & Groups

```text
rpcclient $> enumdomusers
rpcclient $> enumdomgroups
rpcclient $> querygroup 0x200
rpcclient $> querygroupmem 0x200
rpcclient $> queryuser 0x1f4
```
