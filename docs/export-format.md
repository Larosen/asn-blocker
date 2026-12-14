# Export format

`GET /export` returns JSON; `POST /import` (multipart field `file`, optional `confirm_own`, `_csrf`) accepts versions 1 and 2.

Version 2 is a superset of version 1. Keys, in order:

- `version`: `2`.
- `asns`: `{asn, name, action, note, expires_at, origin}` sorted by `asn`. `origin` is new in version 2.
- `vpn`: `{provider, country}` sorted by provider, then country (upper-case).
- `vpn_modes`: provider to `exact` or `net`; always present (`{}` when empty).
- `lists`: new in version 2, e.g. `{"spamhaus_asndrop": {"action": "ban"}}`; `{}` when no list is on.
- `exemptions`: `{kind: "asn"|"cidr", value, note}`, ASNs first.
- `watch`: `{ip, note}`.

Not exported: self-protection, settings, notification, CrowdSec, sign-in and OIDC configuration, runs, audit log.

Import checks the whole file before writing anything, then writes in one transaction and adds one `import` audit row.
Unknown keys are ignored. Rules, exemptions and VPN entries get origin `import`. VPN countries are upper-cased, unknown
providers and malformed country codes are skipped, `vpn_modes` are merged into the stored ones. An ASN that is the
network the user is connected from needs the `confirm_own` field. Nothing absent from the file is deleted.
