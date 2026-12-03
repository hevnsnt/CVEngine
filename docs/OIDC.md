# Single sign-on with OpenID Connect

cvENGINE can sign people in through any OpenID Connect (OIDC) provider: Google, Microsoft Entra ID, Okta, Keycloak, Authentik, or a hosting provider's own sign-in portal. The sign-in page then shows a button beside the password form. Password sign-in and its two-step code keep working unless you hide the form.

Nothing changes until you set `CVENGINE_OIDC_ISSUER` and `CVENGINE_OIDC_CLIENT_ID`. Without them the button is hidden and `/login/oidc/` answers 404.

## How it works

1. The button sends the browser to `/login/oidc/`. The server reads the provider's discovery document (`ISSUER/.well-known/openid-configuration`), keeps a fresh state value, nonce and PKCE verifier in the browser's session, and sends the browser to the provider's sign-in page.
2. The provider sends the browser back to `/login/oidc/callback/` with a one-time code. The server refuses the request unless its state matches the one this browser's session holds (so another site cannot finish a sign-in in your browser), then trades the code and the PKCE verifier for an ID token at the provider's token endpoint.
3. The ID token is checked before anything else happens:
   - its signature, against the provider's published keys (JWKS). Only asymmetric algorithms (RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512) are accepted; `none` and the HMAC algorithms are refused. The key set is cached for an hour, and a token signed with a key the cache does not hold makes the server fetch the key set again (at most once a minute), so a key rotation at the provider needs no restart;
   - the issuer (`iss`) must equal `CVENGINE_OIDC_ISSUER`, the audience (`aud`) must include `CVENGINE_OIDC_CLIENT_ID` (and with several audiences, `azp` must be the client id), the token must not have expired (`exp`), must have been issued in the last ten minutes (`iat`), and its `nonce` must match the one kept in step 1. A minute of clock difference is allowed;
   - the token must carry an email address that the provider marks as verified (`email_verified` true, or the claim `CVENGINE_OIDC_EMAIL_VERIFIED_CLAIM` names). With `CVENGINE_OIDC_ALLOWED_DOMAINS` set, the address must be in one of those domains (an exact domain match).
4. The server finds the account (next section) and signs the person in.

The signature check is done by the `cryptography` library, which cvENGINE already uses; see [Why no new library](#why-no-new-library).

## Which account a sign-in opens

In this order:

1. **A linked account.** Once a provider account is linked to a user (by its issuer and subject, the provider's stable id for the person), it always signs in as that user, even when the email changes later.
2. **A matching email**, only with `CVENGINE_OIDC_MATCH_EMAIL=1`. The one user whose email equals the provider's verified email (case does not matter) is linked and signed in. If two users share the address, nobody is signed in and the audit log says why. Matching is off by default: turn it on when you trust the provider to verify addresses, and pair it with `CVENGINE_OIDC_ALLOWED_DOMAINS`. It covers App Admins too: whoever the provider says owns an App Admin's address signs in as that App Admin, so use it only with a provider your organization controls, or link the App Admins by hand and give them a different email here.
3. **A new user**, only with `CVENGINE_OIDC_CREATE_USERS=1` (off by default). The user is named by the email, has no password and belongs to no organization or project, so they see nothing until an admin gives them a role on **Administration, People**.
4. Otherwise the sign-in is refused with "No account here matches your sign-in".

An administrator can link a provider account to any user, for example when the user's email here differs from the one at the provider:

```
docker compose exec -T web python3 manage.py oidc_link USERNAME --subject SUB
docker compose exec -T web python3 manage.py oidc_link USERNAME --list
docker compose exec -T web python3 manage.py oidc_link USERNAME --unlink --subject SUB
```

`SUB` is the provider's `sub` claim for the person. The easiest place to read it is the audit log: a refused sign-in (`account.oidc_refused`, reason `user_not_found`) records the email and the subject. A provider account can be linked to one user only.

## Two-step sign-in

A sign-in through the provider does not ask for this server's two-step code, and an organization that requires two-step sign-in does not send a single sign-on session to enroll one. **Turn on MFA at your provider instead**: Google 2-Step Verification, Entra ID Conditional Access or security defaults, an Okta sign-on policy. The server's own two-step code (TOTP) still protects every password sign-in, including the break-glass one below. A user with a temporary password who signs in through the provider is not sent to choose a password either, because they did not use one.

## Hiding the password form

With `CVENGINE_OIDC_HIDE_PASSWORD_LOGIN=1` the sign-in page shows only the button. The password form stays at `/login/?password=1` as a break-glass sign-in for App Admins (superusers) only, with its two-step code: use it when the provider is down or misconfigured. Anyone else who enters a correct password there is refused and the audit log records `account.password_login_refused`. Keep at least one App Admin with a strong password and a two-step code.

## Settings

Set these in `.env` and run `make up`. The full list is in [CONFIGURATION.md](CONFIGURATION.md#single-sign-on-openid-connect).

| Variable | Default | Purpose |
| --- | --- | --- |
| `CVENGINE_OIDC_ISSUER` | none | The provider's issuer URL, exactly as its discovery document states it (https only). |
| `CVENGINE_OIDC_CLIENT_ID` | none | The client (application) id you registered at the provider. |
| `CVENGINE_OIDC_CLIENT_SECRET_FILE` | none | A file holding the client secret, readable by the web container. Leave unset for a public client that uses PKCE alone. |
| `CVENGINE_OIDC_SCOPES` | `openid email profile` | The scopes asked for. `openid` is always added. |
| `CVENGINE_OIDC_BUTTON_LABEL` | `Sign in with single sign-on` | The button's text, for example `Sign in with Google`. |
| `CVENGINE_OIDC_ALLOWED_DOMAINS` | none (any) | Email domains allowed to sign in, comma separated. |
| `CVENGINE_OIDC_MATCH_EMAIL` | `0` | `1` links a first sign-in to the existing user with the same verified email. |
| `CVENGINE_OIDC_CREATE_USERS` | `0` | `1` creates a user (no password, no access) for a verified person with no account. |
| `CVENGINE_OIDC_HIDE_PASSWORD_LOGIN` | `0` | `1` hides the password form; it stays at `/login/?password=1` for App Admins. |
| `CVENGINE_OIDC_EMAIL_VERIFIED_CLAIM` | `email_verified` | The claim that says the email is verified. |
| `CVENGINE_OIDC_REDIRECT_URI` | `https://<this server>/login/oidc/callback/` | Set it when the server is reached through an address the request does not show. |

To keep the secret out of `.env`, put it in a file under `secrets/` and mount it into the web container with an overlay, for example `secrets/oidc-client-secret` mounted read-only at `/run/secrets/oidc-client-secret`, then set `CVENGINE_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc-client-secret`.

In every provider, register the redirect URI `https://YOUR-SERVER/login/oidc/callback/` (your `DOMAIN_NAME` or public address, with the trailing slash).

## Google

1. In the Google Cloud console, open **APIs and Services, OAuth consent screen** and configure it (Internal for a Google Workspace organization, so only your users can sign in).
2. Open **Credentials, Create credentials, OAuth client ID**, choose **Web application**, and add the redirect URI under **Authorized redirect URIs**.
3. Copy the client id and the client secret.
4. In `.env`:

```
CVENGINE_OIDC_ISSUER=https://accounts.google.com
CVENGINE_OIDC_CLIENT_ID=1234567890-abc.apps.googleusercontent.com
CVENGINE_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc-client-secret
CVENGINE_OIDC_BUTTON_LABEL=Sign in with Google
CVENGINE_OIDC_ALLOWED_DOMAINS=example.com
CVENGINE_OIDC_MATCH_EMAIL=1
```

Google sends `email_verified` in the ID token. Always set `CVENGINE_OIDC_ALLOWED_DOMAINS` with Google, because any Google account can otherwise reach the consent screen of an External app.

## Microsoft Entra ID

1. In the Entra admin center, open **Applications, App registrations, New registration**. Choose **Accounts in this organizational directory only**, and add the redirect URI as a **Web** platform.
2. Under **Certificates and secrets**, create a client secret and copy its value.
3. Under **Token configuration, Add optional claim**, choose the **ID** token and add `email` and `xms_edov` (the email domain owner verified claim). Entra does not send `email_verified`; `xms_edov` says the same thing.
4. Under **Overview**, copy the **Application (client) ID** and the **Directory (tenant) ID**.
5. In `.env` (use your tenant id; the `common` and `organizations` endpoints are refused, because their issuer is not one fixed tenant):

```
CVENGINE_OIDC_ISSUER=https://login.microsoftonline.com/TENANT-ID/v2.0
CVENGINE_OIDC_CLIENT_ID=APPLICATION-CLIENT-ID
CVENGINE_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc-client-secret
CVENGINE_OIDC_BUTTON_LABEL=Sign in with Microsoft
CVENGINE_OIDC_EMAIL_VERIFIED_CLAIM=xms_edov
CVENGINE_OIDC_MATCH_EMAIL=1
```

Users without a mailbox or email address in Entra have no `email` claim and are refused; give them an email address in Entra first.

## Okta

1. In the Okta admin console, open **Applications, Create App Integration**, choose **OIDC** and **Web Application**.
2. Add the redirect URI under **Sign-in redirect URIs**, and assign the people or groups who may sign in.
3. Copy the client id and client secret from the application's **General** tab.
4. The issuer is your Okta domain (the org authorization server), or a custom authorization server's issuer (**Security, API**), for example `https://example.okta.com/oauth2/default`.
5. In `.env`:

```
CVENGINE_OIDC_ISSUER=https://example.okta.com
CVENGINE_OIDC_CLIENT_ID=0oa1example
CVENGINE_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc-client-secret
CVENGINE_OIDC_BUTTON_LABEL=Sign in with Okta
CVENGINE_OIDC_MATCH_EMAIL=1
```

Okta sends `email_verified` when the `email` scope is asked for.

## Any other provider

Any provider that publishes a discovery document, signs ID tokens with an RSA or EC key and returns a verified email works the same way: register a confidential web client with the redirect URI, then set the issuer, the client id and the secret file. A hosted cvENGINE server signs in through its hosting provider's portal the same way, with that portal's issuer and client.

## Audit log

Every single sign-on event is written to the audit log ([TENANCY.md](TENANCY.md#audit-log)): `account.oidc_login` (a sign-in, with the address and how the account was found), `account.oidc_linked` (a link made by email match, by user creation or by an admin), `account.oidc_unlinked`, `account.oidc_created`, `account.oidc_refused` (a refusal after the state check, with its reason, for example `bad_nonce`, `bad_audience`, `expired`, `email_not_verified`, `domain_not_allowed` or `user_not_found`) and `account.password_login_refused`. A callback with a wrong or missing state is not written, because anyone can open that address; it counts toward a limit of 30 failures per client address in 10 minutes, after which the address is refused for the rest of that window.

## Signing out

Signing out ends the cvENGINE session only. The provider's own session stays, so the button may sign the person in again without asking for a password. Sign out at the provider too on a shared computer.

## Why no new library

The flow needs one thing a library is really for: checking an RSA or EC signature. That is done by `cryptography`, which cvENGINE already pins and which is maintained by the Python Cryptographic Authority. The rest (a discovery document, a redirect with PKCE, one token request, the claim checks) is a few small functions in `web/tenancy/oidc.py` with tests for every refusal. Authlib, mozilla-django-oidc and PyJWT are not in the dependency tree. Adding one would bring a new pinned package to review and keep up to date, and mozilla-django-oidc in particular brings its own views and settings, which do not offer the email verification, domain and break-glass rules above without overriding most of it.

## Troubleshooting

- **"The single sign-on provider cannot be reached"**: the web container cannot fetch the discovery document. Check the issuer URL (open `ISSUER/.well-known/openid-configuration` in a browser; its `issuer` must equal your setting exactly, without a trailing slash difference) and outbound HTTPS from the server.
- **`bad_audience`**: the client id does not match the application the token was issued to.
- **`email_not_verified`** with Entra: add the `xms_edov` optional claim and set `CVENGINE_OIDC_EMAIL_VERIFIED_CLAIM=xms_edov`.
- **`user_not_found`**: turn on `CVENGINE_OIDC_MATCH_EMAIL`, give the user the same email here, or link the account with `manage.py oidc_link`.
- **`expired` or `bad_issued_at`** on every sign-in: the server's clock is off; check that the host syncs its time.
