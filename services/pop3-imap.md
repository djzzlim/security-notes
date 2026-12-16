# Port 110/995 (POP3) & Port 143/993 (IMAP)

- **POP3**: Ports `110` (plaintext) and `995` (TLS/SSL). Simple retrieval/deletion of emails.
- **IMAP**: Ports `143` (plaintext) and `993` (TLS/SSL). Supports online folder management, hierarchical mailboxes, and multi-client synchronization.

## IMAP Commands

| Command | Description |
| :--- | :--- |
| `1 LOGIN username password` | User's login |
| `1 LIST "" *` | Lists all directories |
| `1 CREATE "INBOX"` | Creates a mailbox |
| `1 DELETE "INBOX"` | Deletes a mailbox |
| `1 RENAME "ToRead" "Important"` | Renames a mailbox |
| `1 LSUB "" *` | Lists active/subscribed mailboxes |
| `1 SELECT INBOX` | Selects a mailbox to access messages |
| `1 UNSELECT INBOX` | Exits the selected mailbox |
| `1 FETCH <ID> all` | Retrieves data associated with a message |
| `1 fetch 1:* all` | Retrieves all messages |
| `1 fetch 1 (body[])` | Retrieves a specific message body |
| `1 CLOSE` | Removes messages with the Deleted flag set |
| `1 LOGOUT` | Closes the IMAP connection |

## POP3 Commands

| Command | Description |
| :--- | :--- |
| `USER username` | Identifies the user |
| `PASS password` | Authenticates the user |
| `STAT` | Requests number and size of saved emails |
| `LIST` | Lists number and size of all emails |
| `RETR id` | Delivers the requested email by ID |
| `DELE id` | Deletes the requested email by ID |
| `CAPA` | Displays server capabilities |
| `RSET` | Resets transmitted information |
| `QUIT` | Closes the POP3 connection |

## Dangerous Configuration Settings

| Setting | Description |
| :--- | :--- |
| `auth_debug` | Enables all authentication debug logging |
| `auth_debug_passwords` | Logs submitted passwords and schemes |
| `auth_verbose` | Logs unsuccessful authentication attempts and reasons |
| `auth_verbose_passwords` | Logs passwords used for authentication |
| `auth_anonymous_username` | Specifies username for `ANONYMOUS` SASL login |

## Footprinting & Interaction

### Nmap

```bash
sudo nmap <TARGET_IP> -sV -p110,143,993,995 -sC
```

### cURL (IMAPS)

```bash
curl -k 'imaps://<TARGET_IP>' --user user:p4ssw0rd
curl -k 'imaps://<TARGET_IP>' --user user:p4ssw0rd -v
```

### OpenSSL (TLS Interaction)

```bash
# POP3S
openssl s_client -connect <TARGET_IP>:pop3s

# IMAPS
openssl s_client -connect <TARGET_IP>:imaps
```
