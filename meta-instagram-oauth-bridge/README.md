# Meta OAuth callback bridge

The service handles the Meta OAuth return for the local Engaje Publisher. Instagram keeps its fixed localhost relay. Facebook Pages and Threads exchange authorization codes server-side so app secrets are never shipped in the desktop installer.

## Facebook Pages flow

1. Meta redirects the one-time authorization code and state to the fixed HTTPS callback.
2. The bridge exchanges the code and long-lived user token with Meta, checks `pages_show_list`, `pages_read_engagement`, `pages_manage_posts`, and `business_management`, then lists only Pages the person authorized. `business_management` is needed for Pages linked to a Business Portfolio; the person must also have a role in that business. `read_insights` remains optional and does not block publishing.
3. Page tokens and their `appsecret_proof` values stay only in process memory for at most three minutes. The browser receives a random 256-bit one-time handoff ID and the OAuth state, never a token or code.
4. The local desktop app verifies its pending OAuth state, redeems the handoff over HTTPS, and stores each Page token/proof encrypted in its own local vault.
5. Facebook photos/videos upload directly from the desktop to Meta Graph; media never passes through this service.

## Threads flow

1. Threads redirects the authorization code and state to the fixed HTTPS callback.
2. The bridge exchanges the code for short-lived and then long-lived Threads tokens, reads the authorized Threads profile, and keeps the result in process memory for at most three minutes.
3. The browser receives a random 256-bit one-time handoff ID and the OAuth state, never the code or access token.
4. The local desktop app verifies its pending OAuth state, redeems the handoff over HTTPS, and stores the token encrypted in its local vault.
5. The local app uses the official Threads API to create the media container and publish the selected video or image with its caption.

## Threads lifecycle settings

- OAuth redirect URI: `https://engaje-meta-instagram-oauth-bridge.onrender.com/auth/threads/callback`
- Deauthorize callback: `https://engaje-meta-instagram-oauth-bridge.onrender.com/auth/threads/deauthorize` (accepts Meta form-encoded `signed_request` and verifies it with `THREADS_APP_SECRET`).
- Data deletion callback: `https://engaje-meta-instagram-oauth-bridge.onrender.com/threads/data-deletion` (accepts and verifies Meta's signed POST, returns a confirmation code and a human-readable status/instructions page). The Publisher stores its account profile and encrypted access token on the user's Windows computer; the user removes those from the Threads account card in the app. This service does not hold a permanent copy of that account data. Published-post history can remain in the local app after account removal.

The handoff is single-use, bound to the OAuth state, expires after three minutes, and is erased from memory after redemption/expiry. The bridge does not intentionally persist or log OAuth codes or access tokens. Render may process operational metadata under its platform policies.

## Render settings

- Root: repository root
- Runtime: Node
- Build: `npm --prefix meta-instagram-oauth-bridge install`
- Start: `npm --prefix meta-instagram-oauth-bridge start`
- Health check: `/healthz`
- Private environment variables: `META_APP_ID`, `META_APP_SECRET`, `THREADS_APP_ID`, and `THREADS_APP_SECRET`; optional `META_GRAPH_VERSION` (defaults to `v26.0`). The Threads credentials are separate from the Facebook app credentials. Never include any secret in the desktop app, a public repository file, screenshots, logs, or reviewer instructions.
- `GET /healthz/threads` reports whether the Threads credentials exist without returning their values.

## Tests

Run `npm --prefix meta-instagram-oauth-bridge test`. The tests mock Meta and cover token exchange, permission validation, state binding, one-time handoff and replay rejection, plus signed Threads deauthorization and data-deletion callbacks.
