# Port 3306 - MySQL / MariaDB

## Footprinting

```bash
sudo nmap <TARGET_IP> -sV -sC -p3306 --script mysql*
```

Metasploit version scan:

```text
use auxiliary/scanner/mysql/mysql_version
set RHOSTS <TARGET_IP>
run
```

## Interaction

```bash
sudo apt install default-mysql-client
mysql -u root -p<PASSWORD> -h <TARGET_IP>
mysql -D <DB_NAME> -e "show tables;"
mysql -D <DB_NAME> -e "select * from flags;"
```

Useful SQL commands:

```sql
show databases;
use <DATABASE>;
show tables;
show columns from <TABLE>;
select * from <TABLE>;
select version();
UPDATE wp_users SET user_pass = MD5('<NEW_PASSWORD>') WHERE user_login = '<USERNAME>';
```

## Dangerous Configuration Settings

- `user`, `password`, `admin_address` (stored in plaintext in `/etc/mysql/mysql.conf.d/mysqld.cnf`)
- `debug`, `sql_warnings`
- `secure_file_priv` (limits file import/export)

## Metasploit Modules

- `auxiliary/scanner/mysql/mysql_login`
- `auxiliary/admin/mysql/mysql_enum`
- `auxiliary/admin/mysql/mysql_sql`
- `auxiliary/scanner/mysql/mysql_file_enum`
- `auxiliary/scanner/mysql/mysql_hashdump`
- `auxiliary/scanner/mysql/mysql_schemadump`
- `auxiliary/scanner/mysql/mysql_writable_dirs`

## SQLite Quick Commands

```sql
sqlite3 <database-name>
.tables
PRAGMA table_info(customers);
SELECT * FROM customers;
```
