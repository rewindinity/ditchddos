# Under Attack mode

What the mode changes, how it switches on and off, and the attack signatures found while it runs.

Back to the [ditchddos-l7 README](../README.md).

While a domain is in the mode, every request that passes the ACME router, the ban check, the uptime
fast path, the whitelist and the WAF also needs a clearance of at least `challenge` (proof of work
by default, with `pow_extra_zeros` more). Rate limits are multiplied by `rate_limit_factor`, stale
cache entries are served for longer, and the challenge page says the site is under heightened
protection.

```json
"under_attack": {
  "auto": true,
  "auto_on_l3": false,
  "cluster_wide": false,
  "min_active_secs": 900,
  "auto_off_after_secs": 600,
  "challenge": "js_pow",
  "pow_extra_zeros": 1,
  "require_fresh": true,
  "clearance_ttl_secs": 600,
  "rate_limit_factor": 0.5,
  "cache_anonymous_html_secs": 0,
  "bypass_paths": [{ "match_type": "prefix", "pattern": "/api/" }],
  "bypass_sets": ["uptime-monitors"],
  "api_paths_action": "pass",
  "trusted_window_secs": 300,
  "new_client_policy": "challenge"
}
```

- **Switching.** By hand in the panel (Overview, the Domains list and each domain), with
  `POST /api/domains/{name}/under-attack` or `POST /api/under-attack` for every domain
  (`{ "mode": "on" | "off" | "auto", "for_secs": 3600 }`), or with
  `ditchddos under-attack on|off|auto|status [domain] [--for 1h]` on the node. A timed `off` holds
  automatic activation back for that long.
- **Automatically.** `auto` turns the mode on when the attack detector opens an L7 incident for the
  domain, on the node that sees it, without asking the panel; `auto_on_l3` does so for every domain of
  a node with an L3 incident; `cluster_wide` has the panel turn it on everywhere. It stays on for at
  least `min_active_secs` and turns off `auto_off_after_secs` after the incident ends.
- **Fresh clearances.** With `require_fresh`, a clearance issued before the mode turned on is
  refused. Clearance cookies carry the time they were issued for this; those issued by earlier
  releases carry none and are never fresh. `clearance_ttl_secs` shortens the clearances issued while
  the mode is on.
- **API paths.** A fetch call cannot solve a challenge page, so `bypass_paths` and `bypass_sets` (IP
  sets, `AS<n>`, `group:<name>` or addresses) are never challenged. `api_paths_action` `pass` leaves
  them to the rate limits; `drop` refuses them.
- **Clients seen before the attack.** Apps that cannot solve a challenge (a Matrix client, say) keep
  working: a client that made a request the WAF let through, with no refusal or rate limit since, in
  the `trusted_window_secs` before the mode turned on is never challenged. Nothing is learned while
  the mode is on, a violation removes the standing, and a violation blocks new standing for the same
  window. Whitelisted addresses and uptime monitors are never challenged either. Everyone else
  without a clearance gets `new_client_policy`: `challenge`, or `drop` to refuse with 403.
- **L3.** On a node where any domain is in the mode, `xdp.under_attack.synproxy` (`on` by default)
  forces the SYN proxy on, and `xdp.under_attack.limits` (shaped like `xdp.node_limits`) tightens the
  XDP limits.
- **State.** The panel's switches are in `state/under_attack.json`, pushed to every worker; a node's
  own automatic activations are in `state/under_attack-local.json`. Both survive a restart.
- **Visibility.** Notifications `under_attack_on` and `under_attack_off`, the gauge
  `ditchddos_under_attack{domain,source}`, the activity log for manual changes, and a badge in the
  panel while any domain on any node is in the mode.

A domain's `waf.under_attack` holds any of the same fields, which then replace the global ones for
that domain.

## Attack signatures

A botnet that keeps every address under the limits still tends to share a TLS stack, a header
order or a query shape. While a domain is under attack, the node looks for the smallest combination
of JA4, User-Agent, header order, HTTP/2 fingerprint, method and query parameter names that covers
80 % of the attack and at most 1 % of normal traffic. Whatever it asks for, the client software it
names may make up at most a quarter of normal traffic, so a flood of form posts does not stop
everyone who posts a form. When several botnets attack at once and none
has that share, a combination of client software alone is enough at 25 % of the attack and at most
0.1 % of normal traffic, and the search goes on for the next. The node offers what it finds in the panel's Under Attack view
(`waf.auto_signatures.mode` `suggest`, the default) or applies it at once (`enforce`), as a
challenge or a block (`waf.auto_signatures.action`). Clients with a clearance, admins, verified
crawlers, trusted proxies and the bypass sets are never stopped by one, and API paths are never
challenged by one; see `api/general/under-attack.md`.
