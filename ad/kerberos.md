# Kerberos Authentication (Port 88)

Kerberos is the default authentication protocol in Windows Active Directory.

## Core Components

| Component | Role |
| :--- | :--- |
| **KDC (Key Distribution Center)** | Runs on Domain Controllers; consists of **AS** and **TGS**. |
| **AS (Authentication Service)** | Validates initial credentials (`AS-REQ`) and issues a **TGT** (`AS-REP`). |
| **TGS (Ticket Granting Service)** | Validates the TGT (`TGS-REQ`) and issues a **Service Ticket** (`TGS-REP`). |
| **TGT (Ticket Granting Ticket)** | Encrypted with `krbtgt` hash; contains Session Key, username, expiration, and **PAC**. |
| **SPN (Service Principal Name)** | Identifies a service instance (`service_class/host:port/service_name`, e.g., `HTTP/web.domain.local`). |
| **PAC (Privilege Attribute Certificate)** | Authorization data (User SID, group memberships, privileges), signed by KDC and service. |

## Authentication Flow (6 Steps)

```text
Client                    KDC (DC)                 Service Server
  |--1. AS-REQ-------------->|                            |
  |   (User + Enc Timestamp) |                            |
  |<-2. AS-REP---------------|                            |
  |   (TGT + Session Key)    |                            |
  |--3. TGS-REQ------------->|                            |
  |   (TGT + SPN)            |                            |
  |<-4. TGS-REP--------------|                            |
  |   (Service Ticket)       |                            |
  |--5. AP-REQ----------------------------------->|       |
  |   (Service Ticket)                            |       |
  |<-6. AP-REP------------------------------------|       |
      (Access Granted)
```

1. **AS-REQ**: Client sends username + timestamp encrypted with user's password hash (pre-authentication).
2. **AS-REP**: KDC returns TGT (encrypted with `krbtgt` hash) + Session Key (encrypted with user's hash).
3. **TGS-REQ**: Client sends TGT + target SPN + authenticator (encrypted with TGT session key).
4. **TGS-REP**: KDC returns Service Ticket (encrypted with service account's NTLM hash) + Service Session Key.
5. **AP-REQ**: Client presents Service Ticket to the target service.
6. **AP-REP**: Service decrypts ticket with its own hash, validates PAC, and grants access.

## Ticket Formats & Conversion

- **`.kirbi`** (Windows / Mimikatz / Rubeus)
- **`.ccache`** (Linux / Impacket)

```cmd
# Windows
Invoke-Mimikatz -Command '"sekurlsa::tickets /export"'
klist
.\Rubeus.exe ptt /ticket:<base64_kirbi>
```

```bash
# Linux
export KRB5CCNAME=/path/to/ticket.ccache
python3 psexec.py -k -no-pass domain/user@target

# Convert .kirbi <-> .ccache
ticketConverter.py ticket.kirbi ticket.ccache
ticketConverter.py ticket.ccache ticket.kirbi
```
