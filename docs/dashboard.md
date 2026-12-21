# Admin Dashboard

pkggate includes an optional, read-only operations dashboard. It shows the active policy, proxy/intel mode, allow/block counters and the 50 most recent audit events in the current process.

## Search and pagination

**Recent decisions** searches locally across package, version, ecosystem, rule, reason, action and request kind. Multiple whitespace-separated terms must all match. Choose 10, 25 or 50 rows per page and use **Previous** / **Next** to navigate; **Clear search** resets the filter and page.

Search and pagination only use the latest 50 events already returned by the overview API. They do not read the JSONL audit file or fetch older events. Changing the filter resets to page 1; refreshing retains the page when possible and clamps it if fewer results remain. Result counts and page changes are announced through a polite live region.

## Enable locally

The dashboard is **disabled by default**. Enabling it requires a token of at least 16 characters; use a generated high-entropy token:

```bash
export PKGGATE_UI_ENABLED=true
export PKGGATE_UI_TOKEN="$(openssl rand -hex 32)"
pkggate
```

Open <http://127.0.0.1:8080/-/pkggate/ui/>. The browser uses HTTP Basic Auth:

- **Username:** `pkggate`
- **Password:** the value of `PKGGATE_UI_TOKEN`

For Docker Compose, set `PKGGATE_UI_ENABLED=true` and `PKGGATE_UI_TOKEN` in your local, uncommitted `.env`, then run `docker compose up --build`. Set `PKGGATE_NPM_PUBLIC_BASE_URL` to the externally reachable pkggate URL as well.

## Security boundaries

- UI routes return an explicit 404 while disabled; they never fall through to the npm upstream.
- Basic Auth is required for HTML, assets and the overview API. Credentials are not stored in browser storage or logs.
- Direct peers are limited to 120 UI requests/minute and 5 failed logins/minute. State is bounded to 1,024 clients.
- Responses use `no-store`, a strict same-origin CSP, `nosniff`, `no-referrer` and frame blocking.
- The API omits client IPs, upstream URLs, allow/deny lists and the UI token. Recent package names and reasons remain sensitive.
- Basic Auth sends credentials on every request. Use the dashboard only on localhost or behind an HTTPS reverse proxy with appropriate access controls.

## Overview API

`GET /-/pkggate/ui/api/overview` returns the package version, global policy values, proxy/intel mode and an audit snapshot. The snapshot is held in memory and reset on restart; the JSONL audit file remains the durable record. The API is read-only and uses the same authentication and rate limits as the HTML UI.

```bash
curl --user "pkggate:${PKGGATE_UI_TOKEN}" \
  http://127.0.0.1:8080/-/pkggate/ui/api/overview
```
