# Microsoft 365 Login for YOURLS

Lets people sign in to the YOURLS admin area with their **Microsoft 365 / Entra ID (Azure AD)**
account, using standard OpenID Connect (Authorization Code flow + PKCE). Access is restricted to
members of one or more **Entra ID groups** you choose. Local username/password accounts defined
in `config.php` work by default; an option on the plugin settings page can disable local admin
login after Microsoft sign-in has been verified.

## How it works

- Adds a "Sign in with Microsoft 365" button above the normal login form. When local admin login
  is disabled, the username/password fields are hidden and browser admin access requires a valid
  Microsoft 365 session.
- On click, redirects to Microsoft's login page (`login.microsoftonline.com`) with PKCE.
- On return, exchanges the authorization code for an ID token, verifies its signature against
  Microsoft's published signing keys (JWKS) and its `iss`/`tid`/`aud`/`nonce`/`exp`/`iat`/`nbf` claims, then checks
  the signed-in account's Entra ID **group membership** against an allow-list before granting
  access.
- On success, sets its own signed session cookie (HMAC'd with a key derived from
  `YOURLS_COOKIEKEY`) and logs the user in as their email address. The cookie is bound to the
  active Entra tenant, client ID, and client secret; changing any of them ends existing SSO sessions.
- No new user database or external service is required beyond Azure AD itself.

**Fails closed**: if no allowed group is configured, no Microsoft 365 account can log in, even
if the app registration is otherwise valid.

SSO requires a unique, random `YOURLS_COOKIEKEY` of at least 32 characters. The sample key and
the public documentation example are rejected. Configure `YOURLS_SITE` with an HTTPS URL so the
browser uses secure, host-only SSO cookies. SSO is disabled on plain HTTP sites except localhost.
Set `YOURLS_PRIVATE` to `true`; YOURLS does not require authentication when the site is public.

## 1. Register an application in Azure

1. Go to **Entra ID** (Azure AD) → **App registrations** → **New registration** in the
   [Azure Portal](https://portal.azure.com).
2. Give it a name (e.g. "YOURLS").
3. Under **Redirect URI**, choose platform **Web** and enter your YOURLS admin URL, exactly:
   ```
   https://your-yourls-domain.example/admin/index.php
   ```
   (Shown for your install under Plugins → Microsoft 365 Login once the plugin is active.)
4. After creation, note the **Application (client) ID** and **Directory (tenant) ID** from the
   Overview page.
5. Go to **Certificates & secrets** → **New client secret**, and copy the secret **value**
   (not the secret ID) immediately — it's only shown once.
6. No API permissions need to be added beyond the default `openid`/`profile`/`email` (delegated,
   already granted by default for any registered app).
7. **Required, since access is group-based:** go to **Token configuration** → **Add groups
   claim** → check **Security groups**. This opens a small table with separate checkbox columns
   **ID / Access / SAML** — make sure the box under **ID** is checked (it's easy to only tick
   "Access" by mistake, in which case the plugin will never see any group information and will
   reject everyone). This is a one-time setting for the app registration.

## 2. Activate and configure the plugin

1. Download `microsoft365-login.zip` from the release's **Assets** section and extract it into
   `user/plugins/`. The plugin file should be at `user/plugins/microsoft365-login/plugin.php`.
2. In YOURLS admin, go to **Manage Plugins** and activate **Microsoft 365 Login**.
3. Go to **Plugins → Microsoft 365 Login** and fill in:
   - **Tenant ID** — the Directory (tenant) ID, or your verified domain (e.g.
     `contoso.onmicrosoft.com`).
   - **Application (client) ID**
   - **Client secret**
   - **Allowed Entra ID group(s)** — comma-separated **Object ID** (a GUID, not the group's
     display name) — find it under **Entra ID → Groups → (your group) → Overview**. Required;
     requires step 7 above (the groups claim) to be enabled on the app registration.
4. Save. The "Sign in with Microsoft 365" button now appears on the login page.
5. After confirming that Microsoft sign-in works for an allowed account, uncheck **Allow
   username/password login to the admin area** and save if you want SSO-only admin access.
   This blocks direct password submissions and existing local YOURLS login cookies too. The
   setting defaults to enabled, so existing installations retain their local login fallback.

### About group-based access

- The plugin checks the `groups` claim in the ID token against the configured group Object
  ID(s) — no extra Microsoft Graph API call or permission is needed.
- **Overage limit**: if an account belongs to a very large number of groups tenant-wide
  (roughly 200+), Microsoft omits the `groups` claim from the token entirely for that sign-in.
  The plugin treats this as "no group information available" and rejects the sign-in (fails
  closed). The limit is based on the user's total group memberships, not the size of the
  allowed group. If this matters, configure Entra to emit only groups assigned to this
  application, or add a Microsoft Graph lookup before granting access.
- Group membership is captured at sign-in time and cached in the session cookie for its
  lifetime (YOURLS defaults to 7 days). Removing someone from the group in Entra ID takes effect the next
  time they sign in again (i.e. once their current session cookie expires or they log out) —
  not instantly on their next click.

## Alternative: configuring via `config.php` instead of the database

If you'd rather not store the tenant/client ID, secret or allowed group(s) in the database,
define any of these constants in `user/config.php` — a defined constant always takes precedence
over the admin settings page (which will show the field as locked/read-only):

```php
define( 'YOURLS_M365_TENANT_ID', 'contoso.onmicrosoft.com' );
define( 'YOURLS_M365_CLIENT_ID', '00000000-0000-0000-0000-000000000000' );
define( 'YOURLS_M365_CLIENT_SECRET', 'your-client-secret-value' );
define( 'YOURLS_M365_ALLOWED_GROUPS', '00000000-0000-0000-0000-000000000000' );
define( 'YOURLS_M365_ALLOW_LOCAL_LOGIN', '0' ); // optional: disable local admin login
```

## Troubleshooting

Temporarily set `define( 'YOURLS_DEBUG', true );` in `user/config.php` and try signing in again
— the failed-login page will show a debug log at the bottom with the exact reason. Turn it back
off (`false`) once you're done, it shouldn't stay on in production.

- **"this account is not authorized for this site"**, and the debug log shows
  `rejected account not on allow-list: "someone@example.com"` — that identity either isn't a
  member of any allowed group, or (see next point) the token isn't carrying group information
  at all yet.
- **Same rejection even though the account is a member of an allowed group**, and the debug log
  does *not* mention "overage" — the ID token isn't carrying a `groups` claim at all yet. This
  almost always means step 7 above (Token configuration → Add groups claim) either wasn't done,
  or only the **Access** token column was checked instead of **ID**. Fix it in Azure, then sign
  in again (existing sessions/cached tokens won't retroactively gain the claim).
- **The debug log mentions "overage"** — the account belongs to too many groups tenant-wide for
  Microsoft to list them in the token (roughly 200+). Limit the emitted groups to those assigned
  to this application, or add a Graph lookup.
- **"your login attempt expired"** right after coming back from Microsoft — the state cookie set
  before redirecting to Microsoft didn't come back with the browser. Usually caused by taking
  more than 10 minutes to complete sign-in (MFA prompts, etc.), or by `YOURLS_SITE` in
  `config.php` not matching **exactly** (with/without `www.`, `http` vs `https`) the URL actually
  used in the browser.

## Notes

- The plugin identifies users by the `preferred_username` (or `email`) claim from the ID token,
  lower-cased. That value becomes the YOURLS username (`YOURLS_USER`) for that session — it is
  only used for identification/logging, not for the access decision itself.
- API access (`yourls-api.php` with a signature/timestamp or username/password) is untouched by
  this plugin and keeps working as before, even when local admin login is disabled.
- Logging out clears both the normal YOURLS cookie and this plugin's session cookie.
- If Microsoft sign-in becomes unavailable after local admin login is disabled, restore access by
  setting `YOURLS_M365_ALLOW_LOCAL_LOGIN` to `'1'` in `user/config.php`, or by changing the saved
  `m365_allow_local_login` option to `1` in the database. A defined constant takes precedence
  over the admin setting.
