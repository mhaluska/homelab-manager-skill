# Public DNS zones (Cloudflare, Active24)

`dns_api.py` keeps public DNS zones at external providers as data in `dns/<zone>.yaml` (stdlib only, GitHub issue
#313): what is in the zone, what changed at the provider since, and what a change to the data would do. Providers:
`cloudflare` (REST API v4) and `active24` (the REST API v2 at `rest.active24.cz`, the Websupport template; the
classic `api.active24.com` is not used). Every command but `apply --apply` only reads at the provider; `apply`
writes exactly the plan the user said yes to.

## Setup

Component `dns` (`init_repo.py --add-components dns` adds the `dns:` section and `dns/README.md`). Per provider one
read credential, stored with `check_env.py --store <name>` in the user's own terminal:
- Cloudflare: My Profile → API Tokens → Create Token → Custom token with Zone → DNS → Read and Zone → Zone → Read,
  Zone Resources limited to the zones to manage (Zone Read looks the zone id up by name; with `zone_id` set per
  zone, DNS Read alone is enough). Secret `cloudflare-ro`, kind `env` (the token), e.g.
  `cloudflare-ro: {service: homelab/cloudflare-ro, kind: env, env: CLOUDFLARE_RO_TOKEN}`.
- Cloudflare writes (`apply`): a second token with Zone → DNS → Edit on the same zones, secret `cloudflare-rw`
  (`{service: homelab/cloudflare-rw, kind: env, env: CLOUDFLARE_RW_TOKEN}`). Only `apply --apply` uses it.
- Active24: Customer panel → API → a key for the REST API (key and secret). It can't be limited to reads or to one
  zone: anyone with it can change every domain of the account, so say so when asking for it. As the read secret
  the client sends nothing but GET with it (refused before sending); it writes only in `apply --apply`. Secret
  `active24` for both, kind `user_password`, value `API_KEY:API_SECRET`.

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
- `check [ZONE …] [--no-resolve]`: cross-checks → findings in `discovery/dns.json`, which `security_audit.py`
  lists in a "Public DNS" section (counted apart). See Check below.

## Check

`dns_api.py check` reads the zones (read secrets) and `discovery/opnsense.json`, which `opnsense_api.py audit`
writes: each firewall's HAProxy host rules (host and SNI ACLs that an enabled `use_backend` action on an enabled
frontend uses: exact, suffix, prefix, substring or regex) and the names of its enabled ACME certificates. Run the
OPNsense audit first; without it only the DNS-only checks run. Findings (keys end in the name):
- `dns-haproxy-host-without-record-<name>` (low): HAProxy routes a name of a managed zone that has no A, AAAA or
  CNAME (nor a wildcard covering it): a rule left behind after a removal, or a record missing.
- `dns-acme-name-without-record-<name>` (low): an ACME certificate names it, the zone doesn't answer for it;
  HTTP-01 renewal fails for that name. Wildcard names are skipped.
- `dns-dangling-cname-<name>` (low): a CNAME to a name of a zone read in the same run that has no records there.
- `dns-cname-nxdomain-<name>` (medium): a CNAME to a name outside these zones that the public DNS answers with
  NXDOMAIN (`dig`, at most 300 lookups; `--no-resolve` skips them). Whoever registers the target serves the name
  (subdomain takeover): remove the record or fix it.
- `dns-private-address-<name>` (low): an A/AAAA in RFC 1918, CGNAT, loopback, link-local or ULA space.

Notes, not findings: names through a Cloudflare Tunnel (`*.cfargotunnel.com` targets), and names on the address
of a name HAProxy serves but without a HAProxy rule of their own (port forwards such as VPN, mail or TURN, or
leftovers after a removal; useful when decommissioning). A zone delegated to another provider is not checked.
Accept a finding the user keeps in `dns.accept` in homelab.yaml (keys or patterns, `dns-private-address-*`);
`check` names accept entries no finding has any more.

## Apply

With the user's yes to the plan shown (and an explicit yes to each destructive change), under the zone's write
secret: `with_secrets.py cloudflare-rw -- python3 $HM/scripts/dns_api.py apply <zone> --plan-id <id>
[--allow-destructive] --apply`. Without `--apply` it is a dry run with the read secret: the plan and the
per-record operations it would send. With `--apply` it reads the zone again and refuses when the plan id differs
(the zone or the data changed since the user saw it; record ids and the zone are part of the id), or when destructive changes
lack `--allow-destructive`. Then:
1. Snapshot: the live zone in the data format → `dns/export/<zone>.yaml` (commit it with the data change).
2. The writes. A changed record set keeps its records where it can: a dropped value paired with a new one is an
   update (a CNAME's new target is one update, never a delete and a create), the rest deletes and creates; TTL,
   proxied and comment are kept unless the data sets them. Cloudflare: one atomic batch request (deletes, updates,
   creates; more than 200 operations go in several, each atomic). Active24: one request per record, updates,
   then creates, then deletes, stopping at the first failure; the output says how many were done, and `plan`
   shows what is left.
3. Verify: the zone read back must match the data (else exit 1 and the remaining differences); the result goes
   to `discovery/dns.json`. Say that resolvers may serve the old answers until the old TTL runs out.

Undo: copy `dns/export/<zone>.yaml` over `dns/<zone>.yaml` (keep its `zone`, `managed` and `records`), `plan`,
then `apply` with the user's yes, like any change. Removing a guest's public name: delete its entries from the
data (or `absent: true`), plan, apply.

## Decommission

When a guest or service goes away, `forget_host.py <name> [<ip>] --dry-run` (references/discovery.md) also
lists what still names it in public DNS and on the firewalls; `dns_api.py forget NAME|IP …` lists the same
(local: the data files and `discovery/opnsense.json`, no provider call). A record set goes when:
- its first label is the host's name (`web1`, `web1.lab`), or it is a CNAME to such a name;
- it is an A/AAAA holding one of the given addresses (only that value when the set holds others);
- HAProxy sends its name only to the host: the host's HAProxy servers (by address, or a server name of the host's
  name then `-`, `_` or `.`: `vm-docker1-80`, `htz-alerta1_http`), the backends with no other server, the exact
  host rules that send only to those backends. A name another rule still routes (any firewall) is kept, and said;
- it is a CNAME to a name that goes (chains followed).
MX, SRV, NS, CAA and TXT values naming a removed name are listed, never changed. A name that more than three
CNAMEs point at gets a warning: that is a shared front (HAProxy's public name, a tunnel), not a guest; name the
guest behind it instead. On the firewalls it lists the HAProxy servers, backends and rules and the ACME
certificate names to remove (refresh `opnsense_api.py audit` first when they changed): `opnsense_api.py unpublish
<fw> --host <name>` removes a name's HAProxy chain (references/windows-appliances.md); ACME certificates stay a manual
step (it names the entry that no longer has a user). With the user's yes: `forget … --write` removes the entries from `dns/<zone>.yaml`
(`absent: true` in a `managed: listed` zone, so the record goes at the provider too), then `plan` and `apply`
each zone with its own yes (removals need `--allow-destructive`). Run `opnsense_api.py audit` and
`dns_api.py check` afterwards: what is left shows up there.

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
  `port`, `weight`. Writes (create, update and delete verified with a TXT record): `POST …/dns/record`, `PUT
  …/dns/record/<id>` (keeps the id), `DELETE …/dns/record/<id>`, each with `type`, `name` relative to the zone (a
  full name gets the zone appended again), `content`, `ttl` and for MX/SRV `priority`, `weight`, `port`; a record
  set without a TTL in the data gets 600. The writer sends only A, AAAA, CNAME, MX, TXT, SRV and NS, and nothing
  at the zone apex (the apex's name form is not verified yet): change those in the web UI. Records whose fields
  the script doesn't know (CAA, TLSA …) are not managed at all: `info` names them.
