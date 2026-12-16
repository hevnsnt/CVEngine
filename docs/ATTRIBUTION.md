# Host attribution

Scans can pick up hosts the target organization does not own: a name behind a shared CDN, a name on a third-party SaaS, or a cloud
address that was released and given to someone else. Every host row therefore carries an `attribution` block that says how sure
cvENGINE is that the host is the organization's own, and the signals behind that answer.

```json
"attribution": {
  "confidence": "high",
  "signals": [
    {"type": "dns", "detail": "www.example.com resolves under example.com to 198.51.100.20 (seen 2026-12-12)"},
    {"type": "tls", "detail": "valid chain, the certificate names www.example.com"},
    {"type": "discovery", "detail": "found by a scan on 2026-11-20"}
  ],
  "flags": []
}
```

Where it appears: each host of `GET projects/{slug}/hosts` and the other host lists (`search`, `list_hosts`, `search_hosts` over MCP), and
the Attribution line of the host page. The block is built from what cvENGINE already stores; it makes no network call when a page is read.

## Signals

Each signal is `{type, detail}`. The types:

| Type | Source | What it says |
|-|-|-|
| `dns` | the host's stored addresses | the name resolves under its target domain, with the date an address was last seen |
| `cname` | the stored CNAME | the name points at a platform (`classify`, the same platform table the shared-address checks use) |
| `platform` | the stored Server header, CDN flag or vendor front rule | a platform serves the name (`hosting.vendor_front_of`) |
| `netblock` | the published ranges of a CDN (Cloudflare, `PROVIDER_RANGES`) or a SaaS vendor (Microsoft 365, `VENDOR_SERVICE_RANGES`) | an address is inside a range the provider publishes |
| `reverse_dns` | the stored reverse DNS of an address | the address reverse-resolves to a name |
| `tls` | the TLS certificate stored for the name (`TlsCertificate`) | the certificate names the host with a valid chain, or names something else, or has expired, or its chain is not trusted |
| `discovery` | `is_imported_subdomain` and `discovered_date` | a person added the name, or a scan found it on a date |
| `lifecycle` | the host record (`HostState`) | the name no longer resolves, and whether its last address still answers |

At most ten signals are listed, in that order. A signal is evidence: a reader can check it against the host page.

## Flags

| Flag | Set when | Shown as |
|-|-|-|
| `shared_cdn` | the name's CNAME or Server header names a CDN, the CDN flag is set, or an address is in a CDN's published edge range | the name's address is shared with other customers of a CDN |
| `third_party_saas` | the name's CNAME, name or Server header names a SaaS, PaaS or storage platform, the vendor front rule holds, or an address is in a SaaS vendor's published service range | the service is run by a third party |
| `ip_reassigned` | the address answers with a certificate that does not name the host, and no CDN or platform explains it | the address may now belong to someone else |
| `dns_no_longer_resolves` | the name has no stored address and the host record says it no longer resolves (its last address may still answer) | the name is gone from DNS |

Flags are listed in that order. A flag never removes a host from a list and never changes what is scanned: the do-not-scan gate, the
scope assertions and the exclusion rules are read exactly as before.

## Confidence

The confidence is `high`, `medium` or `low`, from these rules (`cveFeed.attribution.evaluate`):

1. Count the supporting signals: the name resolves to a stored address (`dns`), a valid certificate names the host (`tls`), and a
   person added the name (`imported`). The count is 0 to 3.
2. If `ip_reassigned` or `dns_no_longer_resolves` is set, the confidence is `low`.
3. Otherwise, with two or more supporting signals the confidence is `high`, or `medium` when a shared flag (`shared_cdn` or
   `third_party_saas`) is set: the name is the organization's, but the server behind it is shared.
4. With one supporting signal, or none, the confidence is `low`.

A host with a single weak signal (a name that resolves and nothing else, such as a forgotten server on an old address) is therefore
listed as `low`, with its signal shown. It is never dropped: a low host is a question for a person, not a hidden finding.

## Cost and tenancy

* No network call and no per-host query. A page of hosts costs at most two lookups for all its names: the TLS certificates of its names,
  and the lifecycle records of the names with no stored address (the only ones the block reads a lifecycle for), in the page's projects.
  The rest comes from rows the page already loads. A single host read on its own makes the same two lookups for itself.
* Only the projects a token can read are looked up, so another organization's token gets none of the block, and none of its hosts.
* The rules are pure functions of stored values, so the same host gives the same block on every read.

## Limits

* The RDAP registrant and the netblock owner of an address are not stored per host, so they are not signals here.
* `ip_reassigned` is a heuristic: a certificate that does not name the host, on an address no platform explains, can also be a
  mistake in the organization's own configuration. It is shown as a flag and as `low`, and a person decides.
