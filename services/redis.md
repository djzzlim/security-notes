# Port 6379 - Redis

```bash
sudo apt-get install redis-tools
redis-cli -h <TARGET_IP>
```

Inside `redis-cli`:

```text
select 0
keys *
```
