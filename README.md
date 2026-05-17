# entra-mfa-radius

A custom RADIUS server that adds Microsoft Entra MFA (push notifications) to Windows RD Gateway — without requiring a separate NPS server.

## The Problem

Microsoft's [NPS Extension for Azure MFA](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-nps-extension-rdg) requires:
- NPS Extension on a **separate server** from the RD Gateway (hard requirement — co-location fails with `REQUEST_FORMAT_ERROR`)
- NPS role is **unavailable on Server Core** (removed since Windows Server 2016)
- A **Datacenter license** or third VM for the dedicated NPS server

For small deployments (e.g., a single Hyper-V host running Standard edition with two VMs), this is a dead end.

## The Solution

`entra-mfa-radius` is a standalone RADIUS server that calls the Azure MFA API directly. It runs on any server — including your Domain Controller (Server Core) — and integrates with RD Gateway through the existing NPS proxy mechanism.

**Authentication flow:**
```
User → RD Gateway → NPS (RADIUS proxy) → entra-mfa-radius → Azure MFA → Push to phone
         (PLUTO)                            (VENUS)
```

1. User enters AD credentials in RDP client
2. RD Gateway's local NPS validates the AD password internally
3. NPS proxies the request (username only, no password) to entra-mfa-radius
4. entra-mfa-radius calls Azure MFA `BeginTwoWayAuthentication` (SyncCall=true)
5. Azure sends push notification to user's Microsoft Authenticator
6. User approves → entra-mfa-radius returns Access-Accept → RDP session connects

Push approval typically takes 5-15 seconds. If the user has TOTP configured instead of push, entra-mfa-radius falls back to a challenge-response flow.

## Prerequisites

- Windows Server with Active Directory (the server running entra-mfa-radius)
- Microsoft Entra ID P1 or P2 licensing
- Users registered for MFA in Microsoft Authenticator
- Entra Cloud Sync or Azure AD Connect (users synced to Entra ID)
- Self-signed certificate registered with the `Azure Multi-Factor Auth Client` service principal (AppId `981f26a1-7f43-403b-a875-f8b09b8cd720`)

## Quick Start

### 1. Build

```bash
# Cross-compile for Windows
GOOS=windows GOARCH=amd64 go build -ldflags "-X main.Version=3.1.0" -o entra-mfa-radius.exe
```

### 2. Certificate Setup

Generate a self-signed certificate and register it with the Azure MFA service principal in your Entra tenant:

```powershell
# On the server that will run entra-mfa-radius
$cert = New-SelfSignedCertificate `
    -Subject "CN=<your-tenant-id>, OU=MFA RADIUS Server" `
    -CertStoreLocation "Cert:\LocalMachine\My" `
    -NotAfter (Get-Date).AddYears(2) `
    -KeySpec KeyExchange `
    -KeyLength 2048

# Export to PFX
$cert | Export-PfxCertificate -FilePath C:\MfaRadius\cert.pfx -Password (ConvertTo-SecureString "your-password" -AsPlainText -Force)

# Grant NETWORK SERVICE access to the private key (required for running as a service)
$keyPath = "C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys\" + $cert.PrivateKey.CspKeyContainerInfo.UniqueKeyContainerName
$acl = Get-Acl $keyPath
$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("NETWORK SERVICE", "Read", "Allow")))
Set-Acl $keyPath $acl
```

Then upload the certificate's public key to the Entra service principal (AppId `981f26a1-7f43-403b-a875-f8b09b8cd720`) via the Microsoft Graph API or Azure Portal.

### 3. Configure

Copy `config.example.json` to `config.json` and fill in your values:

```json
{
  "server": {
    "listen_addr": ":1812",
    "shared_secret": "<random-shared-secret>"
  },
  "ldap": {
    "server": "127.0.0.1",
    "port": 389,
    "base_dn": "DC=contoso,DC=com",
    "domain": "CONTOSO",
    "upn_suffix": "contoso.com"
  },
  "mfa": {
    "tenant_id": "<your-entra-tenant-id>",
    "cert_path": "cert.pfx",
    "cert_password": "<pfx-password>"
  }
}
```

| Field | Description |
|-------|-------------|
| `server.shared_secret` | RADIUS shared secret (must match NPS proxy config) |
| `ldap.domain` | NetBIOS domain name |
| `ldap.upn_suffix` | UPN suffix matching Entra ID (e.g., `contoso.com`) |
| `mfa.tenant_id` | Your Microsoft Entra tenant ID |
| `mfa.app_id` | Azure MFA Client AppId (default: `981f26a1-...`, rarely needs changing) |

### 4. Install as Windows Service

```cmd
sc.exe create MfaRadius binPath= "C:\MfaRadius\mfa-radius.exe" start= auto DisplayName= "MFA RADIUS Server"
sc.exe description MfaRadius "RADIUS server providing Azure MFA push notifications for RD Gateway"
sc.exe failure MfaRadius reset= 86400 actions= restart/5000/restart/10000/restart/30000
sc.exe start MfaRadius
```

To remove:
```cmd
sc.exe stop MfaRadius
sc.exe delete MfaRadius
```

### 5. Configure NPS Proxy (on RD Gateway server)

On the RD Gateway server, configure NPS to proxy RADIUS requests to the entra-mfa-radius server:

1. **Enable Central CAP** on the RD Gateway (via Server Manager or WMI)
2. **Add a Remote RADIUS Server Group** pointing to the entra-mfa-radius server IP and port
3. **Set the Connection Request Policy** to forward authentication to the RADIUS server group
4. **Set RADIUS timeout** to 60 seconds (to accommodate the MFA push wait time)

See the [NPS Proxy Configuration](#nps-proxy-configuration) section below for detailed steps.

### 6. Open Firewall

```powershell
# On the entra-mfa-radius server
New-NetFirewallRule -DisplayName "MFA RADIUS Server" `
    -Direction Inbound -Protocol UDP -LocalPort 1812 `
    -RemoteAddress <rd-gateway-ip> -Action Allow
```

## NPS Proxy Configuration

The RD Gateway server's NPS must be configured to forward RADIUS requests. This requires XML-level configuration because `netsh nps` commands don't reliably set all required fields.

### Key Settings

**Connection Request Policy** (`TS GATEWAY AUTHORIZATION POLICY`):
- `msAuthProviderType` = `2` (RADIUS proxy, not local)
- `msRADIUSServerGroup` = name of your server group

**Remote RADIUS Server Group**:
- Address: IP of the entra-mfa-radius server
- Auth Port: 1812
- Timeout: 60 seconds (critical — MFA push can take up to 60s)
- Shared Secret: must match `server.shared_secret` in config.json

**RD Gateway**:
- Central CAP must be enabled (not Local)

### Method

1. Export NPS config: `netsh nps export filename=C:\temp\nps-backup.xml exportPSK=YES`
2. Modify the XML to update the server group entry and CRP auth provider type
3. Import: `netsh nps import filename=C:\temp\nps-modified.xml`
4. Restart NPS: `Restart-Service IAS -Force`

## How It Works

### Push Notification Flow (primary)

When a user with Microsoft Authenticator push notifications configured connects:

1. entra-mfa-radius calls `BeginTwoWayAuthentication` with `SyncCall=true`
2. Azure sends a push notification to the user's phone
3. The HTTP request blocks until the user responds (up to ~60 seconds)
4. User taps **Approve** → API returns `AuthenticationResult=true`
5. entra-mfa-radius returns RADIUS `Access-Accept`

### TOTP Fallback Flow

If the user's Authenticator is configured for TOTP codes instead of push:

1. `BeginTwoWayAuthentication` returns `AuthenticationResult=challenge` immediately
2. entra-mfa-radius returns RADIUS `Access-Challenge` with a prompt message
3. (NPS proxy currently doesn't relay challenge-response to the RDP client)

### Password+TOTP Concatenation (direct RADIUS)

For RADIUS clients that send credentials directly (not via NPS proxy):

1. User enters password + 6-digit TOTP code as a single string (e.g., `MyPassword123456`)
2. entra-mfa-radius splits the last 6 digits as TOTP
3. Validates password via LDAP bind to Active Directory
4. Validates TOTP via Azure MFA `EndTwoWayAuthentication`

## Configuration Reference

### Server

| Field | Default | Description |
|-------|---------|-------------|
| `listen_addr` | `:1812` | UDP address to listen on |
| `shared_secret` | — | RADIUS shared secret |

### LDAP

| Field | Default | Description |
|-------|---------|-------------|
| `server` | — | LDAP server address (use `127.0.0.1` if co-located with DC) |
| `port` | `389` | LDAP port |
| `use_tls` | `false` | Use LDAPS (port 636) |
| `base_dn` | — | AD base DN (e.g., `DC=contoso,DC=com`) |
| `domain` | — | NetBIOS domain name (e.g., `CONTOSO`) |
| `upn_suffix` | — | **Required.** UPN suffix for Azure MFA lookup (e.g., `contoso.com`) |

### MFA

| Field | Default | Description |
|-------|---------|-------------|
| `tenant_id` | — | **Required.** Microsoft Entra tenant ID |
| `app_id` | `981f26a1-...` | Azure MFA Client service principal AppId |
| `cert_path` | `cert.pfx` | Path to PFX certificate file |
| `cert_password` | — | PFX password |

### Logging

| Field | Default | Description |
|-------|---------|-------------|
| `path` | `mfa-radius.log` | Log file path (relative to executable) |
| `max_size_mb` | `10` | Max log file size before rotation |
| `max_backups` | `5` | Number of rotated log files to keep |
| `max_age_days` | `90` | Max age of rotated log files |
| `debug` | `false` | Log individual RADIUS attributes (verbose) |

## Rollback

To disable MFA and revert to password-only authentication:

1. On the RD Gateway server, change the RD CAP Store from "Central" back to "Local"
2. Restart the TSGateway service

This is an instant rollback — no changes needed on the entra-mfa-radius server.

## Certificate Renewal

The self-signed certificate used for Azure MFA API authentication must be renewed before expiry (typically every 2 years):

1. Generate a new self-signed certificate on the entra-mfa-radius server
2. Upload the new public key to the Entra service principal via Graph API
3. Export the new certificate as PFX and replace the existing `cert.pfx`
4. Restart the entra-mfa-radius service

## Security Notes

- The RADIUS shared secret should be a cryptographically random string (32+ characters)
- `config.json` contains the PFX password — restrict file permissions accordingly
- The PFX file contains a private key — protect it as you would any credential
- entra-mfa-radius needs outbound HTTPS (TCP 443) to Azure endpoints:
  - `login.microsoftonline.com`
  - `strongauthenticationservice.auth.microsoft.com`
  - `adnotifications.windowsazure.com`
  - `credentials.azure.com`

## License

MIT — see [LICENSE](LICENSE).
