# dns/

Public DNS zones as data, managed by the homelab-manager skill through each provider's API (`dns_api.py`,
references/dns.md). The zones and their provider are listed under `dns.zones` in `homelab.yaml`.

- `<zone>.yaml`: one file per zone, one entry per name and type with all its values. Names are relative to the
  zone (`@` is the apex). With `managed: exactly` (the default) record sets that are not listed show up in the
  plan as removals; `absent: true` removes one. The apex NS and SOA, records the provider marks read-only and
  names matching the zone's `ignore` patterns (by default `_acme-challenge`, which certificate renewals write) are
  never planned. Write the first version from the provider with `dns_api.py export <zone>`, so the first `plan`
  shows no changes.

```yaml
zone: example.com
managed: exactly
records:
  - {name: '@', type: MX, ttl: 300, values: [10 mail1.example.net, 20 mail2.example.net]}
  - {name: www, type: CNAME, ttl: auto, values: [example.com], proxied: true}   # proxied, comment: Cloudflare only
  - {name: _dmarc, type: TXT, values: ['v=DMARC1; p=reject']}                   # no ttl: the provider's is kept
  - {name: old, type: A, absent: true}
```

`dns_api.py plan` compares this file with the provider; `drift` records the differences for `drift_report.py`;
`apply <zone> --plan-id <id> --apply` makes the zone match (with your yes to that plan).

- `export/<zone>.yaml`: the zone as it was before the last apply, in the same format. To undo an apply, copy it
  over `<zone>.yaml`, then plan and apply again.
No secrets here: the API credentials live in the keychain (`secrets:` in homelab.yaml).
