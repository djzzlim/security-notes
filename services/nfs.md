# NFS

Back to [Services](README.md) | Related: [SMB](smb.md)

```bash
showmount -e <TARGET_IP>
nxc nfs <TARGET_IP> --enum-shares
```

Mount an authorized export:

```bash
sudo mount -t nfs <TARGET_IP>:/<EXPORT> /mnt/<MOUNT>
```

Review:

* Export path and allowed clients
* `root_squash` versus `no_root_squash`
* File ownership and permissions
* Writable directories and configuration files
