# hm_certificates

The internal CA in the OS trust store, and ACME certificates issued on the host with `community.crypto` (class
`certificates`, GitHub issue #249). With the defaults (both lists empty) it changes nothing.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `hm_certificates_ca_trust` | `[]` | CA certificates to trust: `{name, content \| src, state}` |
| `hm_certificates_acme` | `[]` | ACME certificates (fields below) |
| `hm_certificates_acme_directory` | Let's Encrypt production | ACME directory URL for certificates without their own |
| `hm_certificates_acme_email` | `null` | Account contact |
| `hm_certificates_acme_dir` | `/etc/ssl/hm-acme` | Account key and one directory per certificate |
| `hm_certificates_acme_renew_days` | `30` | Renew when fewer days are left |
| `hm_certificates_acme_terms_agreed` | `false` | Agree to the CA's terms of service when the account is created (the user's yes) |

A CA: `name` (the file name, letters, digits, `.`, `-`, `_`), `content` (one PEM certificate) or `src` (a file
next to the playbook on the controller), `state` (`present` or `absent`). The file lands where the OS family
expects it (`/usr/local/share/ca-certificates` on Debian and Alpine, `/etc/pki/ca-trust/source/anchors` on EL,
`/etc/pki/trust/anchors` on openSUSE, `/etc/ca-certificates/trust-source/anchors` on Arch) and the trust store is
rebuilt (`update-ca-certificates` or `update-ca-trust`).

An ACME certificate: `name`, `domains` (the first is the subject), `challenge` (`http-01` with `webroot`, or
`dns-01` with `dns_tasks`), `directory`, `email`, `key_type` (`ecdsa` P-256, or `rsa` 3072), `owner`, `group`,
`mode` of the private key, `renew_days`, `reload` (services to reload after a new certificate), and for CAs that
need External Account Binding `eab_kid_env` / `eab_hmac_env` (names of controller environment variables that
`with_secrets.py` sets). Files: `<acme_dir>/<name>/privkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem`.

## Examples

```yaml
hm_certificates_ca_trust:
  - name: homelab-root-ca
    src: files/homelab-root-ca.pem

hm_certificates_acme_email: admin@example.com
hm_certificates_acme_terms_agreed: true
hm_certificates_acme:
  - name: www
    domains: [www.example.com, example.com]
    webroot: /var/www/html
    reload: [nginx]
  - name: internal
    domains: [grafana.home.example.com]
    directory: https://ca.home.example.com/acme/acme/directory   # step-ca, trusted through the list above
    challenge: dns-01
    dns_tasks: "{{ playbook_dir }}/tasks/acme-nsupdate.yml"
```

A `dns_tasks` file receives `hm_certificates_dns_records` (`{"_acme-challenge.grafana.home.example.com":
["value"]}`) and `hm_certificates_dns_state` (`present`, then `absent` after validation), e.g. with
`community.general.nsupdate`. Its DNS key comes from `with_secrets.py`, never from the data.

## Behaviour and safety

- The CA trust is applied first, so an internal ACME CA is trusted before certificates are ordered from it.
- Each certificate file is checked with `openssl x509` before it is written to the trust store.
- The account key and the private keys are made on the host and never leave it; `python3-cryptography` is
  installed for the `community.crypto` modules.
- An order happens only when the certificate is missing or has fewer than `renew_days` left; `--check` reports
  which would be ordered and orders nothing. Challenge files and DNS records are removed afterwards, also when the
  validation fails.
- Renewal needs a real run before the certificate expires (the scheduled `--check` runs only report it).
- Not risky in the plan's sense: the trust store only grows by the listed CAs; removing a CA (`state: absent`) can
  break TLS to services it signed, so the plan shows it.

## OS families

Debian, Ubuntu, EL, openSUSE, Alpine, Arch.

## Testing

`molecule test` puts a throwaway test CA (`molecule/default/files/test-ca.pem`, its key discarded) into the trust
store and verifies that `openssl verify` accepts it. ACME needs a reachable CA and is not part of the scenario.
