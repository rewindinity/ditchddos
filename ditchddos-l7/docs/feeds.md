# Feeds, country and ASN sets

Lists that update themselves, country sets from RIPEstat or your own files, and ASN sets.

Back to the [ditchddos-l7 README](../README.md).

`feeds.sources` downloads lists on a schedule (`"manual"`, `{ "every": "12h" }` or
`{ "cron": "15 */6 * * *" }`) into `ipsets/<category>/<name>.cidr`, through guards that drop prefixes
broader than `/8` or `/16`, non-global addresses and protected ones from drop lists, refuse a result
under `min_entries` and hold one that shrank under `max_shrink_ratio` until "Apply anyway". Presets:
`hetrixtools`, `uptimerobot`, `betterstack` (uptime monitors), `bitwire_inbound` (bad networks,
every 6 h, up to 128 MiB), `googlebot` and `bingbot` (known bots, daily, in the `json` format,
which takes every quoted address or prefix), and from
[awesome-lists](https://github.com/mthcht/awesome-lists) `tor_exit` (every 6 h), `open_proxies`
(every 12 h, with a looser shrink guard since public proxies come and go by the hour) and `nordvpn`
(daily). Those three are bad networks only in that a domain may want to treat them apart: until its
`malicious_rules` names one, the default action for listed networks applies, so add a rule such as
`"tor_exit": "challenge"` before adding the preset if blocking is not what you want. The `columns`
format takes the first address on each line, with fields split by whitespace, commas, semicolons or
`|`, so it reads CSV lists; a line without digits is taken for a header.

From [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn), daily: `x4b_vpn_v4` and `x4b_vpn_v6`
(networks of VPN providers) and `x4b_datacenter_v4` (hosting and cloud networks, VPN ones among
them, about 46,000 prefixes). They are bad networks in the same sense as `tor_exit`. X4BNet builds
them from what companies hold, by AS and by hand, so they are neither complete nor exact: some
VPN exits are missing, some addresses have since changed hands, and the datacenter list also holds
crawlers, uptime monitors, company proxies, mail servers and every API client that runs in a cloud.
Give them `challenge` in `malicious_rules`, or name them in an expression rule for a sign-in or
sign-up path, rather than blocking a whole site by them; the panel says so on their cards. The
repository states no licence, so the lists are fetched by each node and never bundled.

An uploaded list (IP sets in the panel, `PUT /api/ipsets/{category}/{file}`) named `.txt`, `.csv`,
`.tsv`, `.json` or `.list`, or sent with `?format=txt|csv|json`, is rewritten as `<name>.cidr`: each
line is read as `.cidr` first and then as a table, JSON gives every quoted address, and prefixes
broader than `/8` or `/16` are left out. A `.cidr` upload is stored as it is. `"layers": ["xdp"]` on a malicious or GeoIP source keeps the list out of
L7's table while XDP enforces it whole; L7 loads it again within a second when XDP stops, and keeps
it on nodes with `trusted_proxies`, since XDP sees only the proxy there. XDP counts as enforcing only
while it is attached to every up interface that holds an address, apart from
`xdp.internal_interfaces` (container bridges by default, see [xdp.md](xdp.md)): one left out would
let its traffic past both layers, so L7 then keeps every set and checks bans itself, and logs the
interfaces missing.

A feed may hold up to 6,000,000 prefixes once aggregated (bitwire's list held about 3.9 to 4.7
million in 2026); an uploaded or pushed set up to 2,000,000. All sets of a node together stay under
8,000,000 in L7's table.

`feeds.countries` fills `ipsets/geoip/<ISO>.cidr`:

```json
"countries": {
  "provider": "ripe",
  "codes": ["CN", "RU", "PL", "DE"],
  "overrides": { "PL": "upload", "DE": "dbip" },
  "schedule": { "every": "24h" }
}
```

- `ripe` asks RIPEstat's `country-resource-list` one country at a time, 300 ms apart, at most every
  6 hours. It lists what the RIRs **registered** to a country, not where addresses are used: complete
  and free of upkeep, but it includes unannounced space and space used abroad. A few territories,
  such as Bouvet Island (`BV`), have no address registered; they get no file and do not fail the job.
- `upload` leaves the country to you: the IP sets upload (`<ISO>.cidr` or `<ISO>.txt`, ranges
  allowed) or `POST /api/countries/import` with a `.tar.gz` or `.zip` of country files, or a CSV with
  every country (`layout` `dbip_country_lite`, `maxmind_geolite2` from the vendor's zip, or `custom`
  columns). Countries RIPEstat or a feed fills are skipped.
- The panel adds every missing country at once with **Add all countries** (IP sets, Countries).
  Request logs take the country from these sets when a request is recorded, so the traffic map shows
  addresses in none of them as unidentified.
- A feed name: a source with `"format": "csv"` or `"archive"` and `"category": "geoip"` fills the
  countries assigned to it from a vendor download. Its URL is treated as a secret.

`feeds.asns` fills `ipsets/asn/AS<n>.cidr` with what each AS announces in BGP (RIPEstat
`announced-prefixes`, through the same pacing and guards as the countries), and
`ipsets/asn/group-<name>.cidr` with the union of each group. Every AS a group names gets its own set
too, so the longest prefix can say which AS an address belongs to:

```json
"asns": {
  "numbers": ["AS13335"],
  "groups": { "hosting": ["AS16509", "AS14061", "AS24940"] },
  "schedule": { "every": "24h" }
}
```

A domain's `waf.asn_rules` (`{ "AS16509": "challenge", "group:hosting": "drop" }`) runs after the
malicious sets and before GeoIP. When an address is in several ASN sets, the AS announcing the
longest prefix decides: its own rule first, else the rules of the groups it belongs to. Path rules
can name `AS<n>` or `group:<name>` in `allowed_sources`. In XDP, `xdp.xdp_asn_sets` drops under the
`asn` preset (`preset_asn`), and `xdp.xdp_asn_pass_sets` whitelists, which also subtracts those
networks from every other drop list a feed writes. Like every pass set, it is a `trust` entry in XDP:
it exempts the networks from lists and bans, not from the SYN proxy, the per-source limits or the
host firewall. Request logs and incidents name the AS. On a log
row, "Which AS is this address?" asks RIPEstat `network-info` from the panel, cached for a day, and
offers to add the AS. The routes are `GET /api/asns`, `POST /api/asns` (`{ "number", "group" }`),
`POST /api/asns/update`, `GET /api/asns/lookup?ip=`, `POST /api/asns/{AS<n>|group-<name>}/apply-held`
and `GET /api/asns/{name}/history`.

The panel's "Networks by AS" lists groups apart from single AS sets, edits a group's members from
any text (one per line, comma lists, rows pasted from a CSV file), removes an AS or a group, and
fetches the members a save adds at once rather than at the next scheduled run. Its "Lists" button
adds a group from a list bundled with the release: `bad_asn` holds the 723 AS of
[bad-asn-list](https://github.com/brianhama/bad-asn-list) (MIT, `src/feeds/asn_lists/NOTICE.md`),
hosting, VPN and proxy networks picked by its author. The first fetch of so many AS takes about
eight minutes, and `feeds.asns` names at most 1,000 AS in all. An AS also serves ordinary customers
and holders change, so such a list is neither complete nor exact: try a group with `challenge`
before you ban by it. `GET /api/asns` lists the bundled lists under `lists`, with `max_asns`.

`ditchddos feeds update countries` and `ditchddos feeds update asns` run the RIPEstat jobs now;
`ditchddos feeds update` runs every feed and both jobs.
