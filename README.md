# DNS Lookup & Domain Risk Checker (MX, SPF, DMARC)

Check whether a domain looks real and how risky it looks, in one call. Give up to 25 domains or URLs and get back the DNS records (A, AAAA, MX, NS), email-security flags (SPF, DMARC policy, CAA) and a transparent 0-100 risk score with the named reasons behind it.

No login, no personal data, no scraping. It only asks public DNS.

## What it checks

- Live DNS: does the domain exist (NXDOMAIN gives status `not_found`), does it have address or mail records, SPF, DMARC and CAA.
- Offline name checks: punycode/IDN names, mixed scripts inside one label (homograph look-alikes), TLDs often abused, many hyphens, many digits, very long names, deep subdomain chains.

The risk score is a transparent heuristic, not a verdict and not a blocklist or reputation lookup. Every point in the score is listed in `riskSignals`. Domain age (WHOIS/RDAP) is not included.

## Input example

```json
{"domains": ["example.com", "https://www.github.com/login"], "checkDns": true}
```

- `domains` (required): 1 to 25 domain names or URLs. Scheme, path and port are stripped. IP addresses, emails and single-label names return `invalid_input`.
- `checkDns` (default true): set false for offline name checks only (fast, no network).

## Output example

```json
{
  "domain": "example.com",
  "normalizedDomain": "example.com",
  "status": "ok",
  "dnsChecked": true,
  "aRecords": ["93.184.216.34"],
  "aaaaRecords": [],
  "mxRecords": ["0 ."],
  "nsRecords": ["a.iana-servers.net", "b.iana-servers.net"],
  "hasSpf": true,
  "hasDmarc": false,
  "dmarcPolicy": null,
  "hasCaa": false,
  "riskScore": 0,
  "riskLevel": "low",
  "riskSignals": [],
  "summary": "Low risk (0/100): no risk signals found",
  "error": null
}
```

`status` is one of `ok`, `invalid_input`, `not_found` (domain does not exist) or `dns_error` (lookup failed or timed out, so nothing can be concluded). Actual records vary over time.

`riskLevel`: low (0-24), medium (25-49), high (50-100), or unknown for invalid input.

## Pricing

US$0.005 per call (one batch of up to 25 domains).

## Limits

- Max 25 domains per call, max 20 records listed per type.
- Uses the public DNS resolver of the runtime; each query times out after about 4 seconds.
- Registrable-domain detection is simple (no Public Suffix List), so unusual multi-part TLDs may be approximated.
- A risk score does not prove a domain is safe or malicious.

## For AI agents (MCP)

This Actor runs as an MCP tool through Apify's MCP server. Copy-paste input:

```json
{"domains": ["example.com"], "checkDns": true}
```

One call checks the whole list and costs US$0.005. Every row has a `status` field so you can tell `not_found` (domain does not exist) from `dns_error` (lookup failed) and `invalid_input` (bad entry). Field names are stable camelCase. Read `riskLevel` for a quick decision and `riskSignals` for the reasons.

## Credits

Built on [idna](https://github.com/kjd/idna) (BSD-3-Clause) for internationalized domain names and [dnspython](https://github.com/rthalley/dnspython) (ISC-style license, as stated in its documentation) for DNS resolution.


---
**Hosted version:** [Apify Store](https://apify.com/chun_yung_lo/domain-dns-trust-checker) · **Docs:** [https://chunyunglo.github.io/afw-tools/domain-dns-trust-checker/](https://chunyunglo.github.io/afw-tools/domain-dns-trust-checker/)
