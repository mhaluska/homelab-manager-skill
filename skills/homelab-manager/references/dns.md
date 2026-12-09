# Public DNS zones (Cloudflare, Active24)

`dns_api.py` keeps public DNS zones at external providers as data in `dns/<zone>.yaml` (stdlib only, GitHub issue
#313): what is in the zone, what changed at the provider since, and what a change to the data would do. Providers:
`cloudflare` (REST API v4) and `active24` (the REST API v2 at `rest.active24.cz`, the Websupport template; the
classic `api.active24.com` is not used). The script only reads at the provider; changes still go through the
provider's web UI (or an API client of the user's own) until a release adds writes.

## Setup

Component `dns` (`init_repo.py --add-components dns` adds the `dns:` section and `dns/README.md`). Per provider one
read credential, stored with `check_env.py --store <name>` in the user's own terminal:
- Cloudflare: My Profile → API Tokens → Create Token → Custom token with Zone → DNS → Read and Zone → Zone → Read,
  Zone Resources limited to the zones to manage (Zone Read looks the zone id up by name; with `zone_id` set per
  zone, DNS Read alone is enough). Secret `cloudflare-ro`, kind `env` (the token), e.g.
  `cloudflare-ro: {service: homelab/cloudflare-ro, kind: env, env: CLOUDFLARE_RO_TOKEN}`.
- Active24: Customer panel → API → a key for the REST API (key and secret). It can't be limited to reads or to one
  zone: anyone with it can change every domain of the account, so say so when asking for it; this script sends
  nothing but GET with it. Secret `active24`, kind `user_password`, value `API_KEY:API_SECRET`.

Then, read-only: `with_secrets.py cloudflare-ro -- python3 $HM/scripts/dns_api.py zones --provider cloudflare`
(and `--provider active24`) lists the zones each credential sees with their delegation; add the ones to manage
with `config_set.py`:

```yaml
dns:
  zones:
    - {name: example.com, provider: cloudflare}
    - {name: example.net, provider: active24, ignore: [_acme-challenge, "_acme-challenge.*", "home A"]}
```

`ro`/`rw` name other secrets (defaults `cloudflare-ro`/`cloudflare-rw`, `active24` for both); `zone_id` skips the
lookup (Cloudflare zone id, Active24 service id); `ignore` replaces the default patterns (fnmatch on the name
relative to the zone, optionally followed by a type): add the dynamic-DNS name a router updates, and anything
another system writes. A domain registered at one provider may be delegated to another (its NS point elsewhere):
`zones` and `info` say `DELEGATED ELSEWHERE` from a `dig NS` lookup; manage such a zone where it is delegated, the
records at the registrar are not served.

## Commands

Under `with_secrets.py <the zones' read secrets> -- python3 $HM/scripts/dns_api.py …`, all read-only:
- `info [ZONE …]`: records per type, what is not managed and why, the delegation, the data file →
  `discovery/dns.json`. Types whose fields the script doesn't know yet (Active24 CAA, TLSA …) are named: they are
  read from their content only.
- `export ZONE [--managed listed]`: the live records into `dns/<zone>.yaml`, so the first `plan` is empty. It
  says when the provider's data can't be written as one record set (different TTLs or comments on one name).
- `plan [ZONE …] [--json]`: the data against the provider per record set: `+` add, `~` change (values, ttl,
  proxied, comment), `-` remove, and a plan id. Destructive: removals and changes that drop values, named with
  what they touch (the zone apex, a wildcard, MX: mail delivery, NS, CAA, DS). Adding values, a TTL, proxied or a
  comment is not destructive.
- `drift [ZONE …]`: each zone's plan → `discovery/dns.json`; `drift_report.py` lists zones that differ (changed
  at the provider, or data not applied yet) and zones delegated elsewhere. Ask which side wins: `export` keeps
  the provider's.
- `get ZONE [--name N] [--type T]`: the live records, normalised, with ids, as JSON.

## Data format

One entry per name and type with all its values; names relative to the zone, `@` the apex. Values in zone-file
form, compared normalised: addresses canonical, host names lower case without the trailing dot, `MX` as
`priority host`, `SRV` as `priority weight port host`, `CAA` as `flags tag "value"`, `TXT` as one unquoted string
(Cloudflare's `"a" "b"` is `ab`). `ttl` is seconds or `auto` (Cloudflare's 1); left out, the provider's TTL is not
compared. `proxied` and `comment` are Cloudflare settings (the comment applies to every record of the set).
`managed: exactly` (default) plans record sets not in the data as removals, `listed` compares only the listed ones;
`absent: true` removes one. Refused: a CNAME beside another type on one name (except Cloudflare's apex, flattened),
the apex NS/SOA, a name matching the zone's ignore patterns, a name twice.

Never planned: the apex NS and SOA, records Cloudflare marks read-only (Email Routing, Pages …), names outside the
zone and names matching `ignore` (default `_acme-challenge` and `_acme-challenge.*`: ACME DNS-01 renewals create
and delete them, so a plan must never remove them mid-renewal).

## Provider notes

- Cloudflare: records are paged (500 a page); `meta.read_only` marks records another Cloudflare product owns.
  Hostnames served through a Cloudflare Tunnel are ordinary CNAMEs to `<tunnel id>.cfargotunnel.com` here;
  deleting one leaves the tunnel's ingress rule in place (the tunnel config is not read yet).
- Active24 (verified on a live account): HTTP Basic with the API key and a hex HMAC-SHA1 of
  `METHOD PATH UNIXTIME` keyed by the secret, the path without the query string; the same instant in `Date` (the
  v1 calls need it) and `X-Date` (ISO 8601 basic, UTC). A wrong Mac clock gives 401. Zones: `GET
  /v1/user/self/zone` (service ids); records: `GET /v2/service/<id>/dns/record`, 20 a page unless `rowsPerPage`
  (the script asks for 500 and follows `totalPages`), names fully qualified, fields `content`, `ttl`, `priority`,
  `port`, `weight`. Not verified yet: the update call and the fields of CAA, TLSA and other rarer types.
