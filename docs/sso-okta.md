# Single sign-on with Okta

StrataView signs people in through Okta with OpenID Connect (authorization code flow with PKCE). You create one
app integration in Okta, give StrataView four environment variables, and restart it. This takes about ten minutes
and needs an Okta admin.

Before you start, decide the address people will use to reach StrataView, for example
`https://strataview.example.com`. Okta redirects back to that exact address, so it must match `STRATAVIEW_URL`.
Okta accepts `http://localhost` for testing; use https for everything else.

## 1. Create the app integration in Okta

1. In the Okta Admin Console, go to **Applications → Applications → Create App Integration**.
2. Choose **OIDC - OpenID Connect** as the sign-in method and **Web Application** as the application type, then
   **Next**.
3. Fill in **General Settings**:

   | Field | Value |
   |---|---|
   | App integration name | `StrataView` |
   | Grant type | **Authorization Code** only. StrataView needs no refresh token or implicit grant from Okta. |
   | Sign-in redirect URIs | `<STRATAVIEW_URL>/api/auth/callback/sso`, e.g. `https://strataview.example.com/api/auth/callback/sso` |
   | Sign-out redirect URIs | leave empty |
   | Assignments | **Limit access to selected groups**, and pick the groups that should use StrataView (for example your AppSec and platform teams) |

4. **Save**.
5. On the app's **General** tab, under **Client Credentials**:
   - keep client authentication as **Client secret**;
   - tick **Proof Key for Code Exchange (PKCE)** (StrataView always sends PKCE);
   - copy the **Client ID** and the **Client secret**.
6. In the app's login settings (**Login initiated by**), choose **App Only**: StrataView does not support starting sign-in from
   the Okta dashboard tile yet.

## 2. Pick the issuer

Use your Okta org's own authorization server, which every Okta org has:

```
https://<your-okta-domain>          e.g. https://acme.okta.com
```

If your Okta admins prefer a custom authorization server, use its issuer instead, for example
`https://acme.okta.com/oauth2/default`. Either works: StrataView reads `<issuer>/.well-known/openid-configuration`
and only needs the `openid`, `profile` and `email` scopes.

## 3. Configure StrataView

| Variable | Value |
|---|---|
| `STRATAVIEW_URL` | the address from the start, no trailing slash |
| `STRATAVIEW_OIDC_ISSUER` | the issuer from step 2 |
| `STRATAVIEW_OIDC_CLIENT_ID` | Client ID from step 1 |
| `STRATAVIEW_OIDC_CLIENT_SECRET` | Client secret from step 1. Keep it in your secret store, not in a file in the repo. |
| `STRATAVIEW_OIDC_NAME` | button label on the sign-in page, e.g. `Okta` (shows as "Continue with Okta") |
| `STRATAVIEW_SSO_DEFAULT_ROLE` | optional, see below |
| `STRATAVIEW_LOCAL_ACCOUNTS` | optional: `off` once SSO works, to turn off email + password sign-in |

PowerShell, for a quick test:

```powershell
$env:STRATAVIEW_URL = "https://strataview.example.com"
$env:STRATAVIEW_OIDC_ISSUER = "https://acme.okta.com"
$env:STRATAVIEW_OIDC_CLIENT_ID = "<client id>"
$env:STRATAVIEW_OIDC_CLIENT_SECRET = "<client secret>"
$env:STRATAVIEW_OIDC_NAME = "Okta"
npm start
```

Restart StrataView after changing them. Check that it picked them up: `GET <STRATAVIEW_URL>/api/auth-config` should
show `"sso":"Okta"`, and the sign-in page should show a **Continue with Okta** button.

## 4. Decide who gets in, and with what role

Okta decides who can authenticate (the groups you assigned in step 1). StrataView decides what they can do. There
are two ways to give roles:

- **Invite only (default).** An admin adds each person's email under **Members** with a role (viewer, editor or
  admin) for one org or all orgs. Anyone Okta lets through who has not been invited is refused.
- **Everyone from Okta gets a default role.** Set `STRATAVIEW_SSO_DEFAULT_ROLE=viewer` and everyone in the
  assigned Okta groups can sign in and read every org. Raise individual people to editor or admin under **Members**.
  This applies only to SSO sign-ins; email + password sign-up stays invite-only.

StrataView matches people by email, so invite the address Okta has as the user's primary email.

Okta group membership is not mapped to StrataView roles yet.

## 5. Moving the first admin over to Okta

If you created the first admin with email + password before setting up SSO, sign in with Okta using the same email.
StrataView links the Okta sign-in to the existing account when Okta reports the email as verified, so the admin keeps
their role. After you have confirmed an admin can sign in through Okta, you can set `STRATAVIEW_LOCAL_ACCOUNTS=off`.

## Troubleshooting

| What you see | Cause and fix |
|---|---|
| Okta shows an error about the redirect URI | The sign-in redirect URI in Okta does not exactly match `<STRATAVIEW_URL>/api/auth/callback/sso`. Check scheme, host, port and that `STRATAVIEW_URL` has no trailing slash. |
| Okta says the user is not assigned to the application | Assign the person, or one of their groups, to the StrataView app in Okta. |
| "This email has not been invited" | Okta signed them in but StrataView has no membership for that email. Invite them under **Members**, or set `STRATAVIEW_SSO_DEFAULT_ROLE`. |
| "Account not linked" after signing in with Okta | A local account with that email already exists and Okta did not report the email as verified. Have an admin remove the local account's membership and invite the email again, then sign in with Okta only. |
| No Okta button on the sign-in page | `STRATAVIEW_OIDC_ISSUER` or `STRATAVIEW_OIDC_CLIENT_ID` is not set in the server's environment. Check `/api/auth-config`. |
| Sign-in fails right after Okta, with an error about the issuer or discovery | StrataView can't reach `<issuer>/.well-known/openid-configuration`. Check the issuer has no extra path and that the server can reach Okta (proxy, firewall). |

Signing out of StrataView ends the StrataView session only; it does not sign the person out of Okta.

MCP clients (Claude Code) and personal access tokens are unaffected: when Claude Code opens the browser to connect,
people sign in to StrataView with the same Okta button.
