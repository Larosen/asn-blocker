# Access to the web UI

The UI decides what your server blocks, so it must not be reachable from the internet without a login. Ports
published with `ports:` also bypass host firewalls such as UFW. That is why the container publishes no port and is
reached through the Docker network.

## Behind a reverse proxy with SSO (recommended)

1. Attach asn-blocker to a Docker network your proxy can reach and point a route with authentication at
   `http://asn-blocker:8080`.
2. Open the UI through that route and choose **Reverse proxy** during setup.
   - **Trusted proxies** is filled in with the proxy the request came from, by container name where Docker knows it
     (for example `gerbil.pangolin`). A name keeps working when the proxy container is recreated with a new IP.
     Every trusted address may send any username, so never trust a whole shared Docker network.
   - **Header with username** is the header your proxy sets after login. It must be one the proxy always removes
     from incoming requests: `Remote-User` for Pangolin (Badger 1.2.1 or newer), or the user header from
     `authResponseHeaders` for Authentik or Authelia forward auth (`X-authentik-username`, `Remote-User`).

Setup checks that the current request meets both conditions, so a typo cannot lock you out. Requests carrying the
username header twice are rejected. Don't add bypass rules without authentication for this route.

The UI keeps one long-lived request per open tab for live updates (`/events`). nginx honours the
`X-Accel-Buffering: no` header the app sends; Traefik and Pangolin need no setting.

If sign-in fails, the **No access** page shows the address the request came from and the headers it received.
Trust a proxy again with:

```bash
docker exec asn-blocker asn-blocker trust-proxy gerbil            # container name, IP or CIDR
docker exec asn-blocker asn-blocker untrust-proxy 172.18.0.11/32  # remove an old entry
```

## OpenID Connect

asn-blocker can sign users in itself against an identity provider such as Dex, Authentik or Keycloak, with the
authorization code flow and PKCE. The setup, the fields and an example are in the [README](../README.md#openid-connect).
In short:

- Set the **Public URL** (the address users open). The redirect URI at the provider is `<public URL>/auth/oidc/callback`.
- The container must reach the issuer URL; the issuer's `/.well-known/openid-configuration` is read when you save.
- Limit who may sign in with allowed users or groups. If both are empty, you have to tick that any account at the
  provider may sign in.
- Tick **Keep local sign-in as a fallback** if you want the local account to work when the provider is down. If you
  lock yourself out anyway, `docker exec asn-blocker asn-blocker reset-auth` returns to the setup page. The
  fallback sign-in is on the `/login` page, and a local session ends as soon as the fallback is switched off.
- The **Public URL** has to be the address you have open when you save: a URL the browser's `Origin` would not match
  is refused, because every later save would fail. The default ports (`:443` for https, `:80` for http) may be
  written or left out. `reset-auth` clears the public URL together with the sign-in mode, so a wrong one cannot
  keep the setup page from working.
- Saving a new local password or user name, or other allowed users, groups or provider settings ends every other
  session. The session you save from stays signed in until it expires, even if the new rules would no longer admit
  you, so you can still correct a mistake.
- Trusted proxies shorter than `/8` (IPv4) or `/16` (IPv6) are refused.

The sign-in error page names the reason: provider unreachable, wrong client secret, user not allowed, expired
attempt. Failed and denied attempts are in the audit log (**Log**).

## Built-in login

Without an SSO proxy or identity provider, choose **Local account**: a user name and a password of at least 12
characters. Sessions last 12 hours, and sign-in is throttled after 5 failed attempts within 15 minutes. Put a
TLS-terminating proxy in front of it anyway.

## SSH tunnel for a first test

Publish the port on localhost only:

```yaml
    ports: ["127.0.0.1:18080:8080"]
```

```bash
ssh -L 18080:127.0.0.1:18080 user@your-server   # then open http://localhost:18080
```

Choose **Local account** in this case. Proxy mode can only be set up through the proxy itself.

## Network isolation

asn-blocker only needs to reach the CrowdSec LAPI and to be reached by your proxy. If your proxy network also hosts
other services, use two dedicated networks instead:

```bash
docker network create asnb-proxy && docker network connect asnb-proxy <proxy-container>
docker network create asnb-lapi  && docker network connect asnb-lapi crowdsec
```

Attach asn-blocker to both (`external: true`) and run the `connect` commands again when those containers are
recreated.

There is no Docker socket mode: asn-blocker talks to CrowdSec only through the LAPI.
