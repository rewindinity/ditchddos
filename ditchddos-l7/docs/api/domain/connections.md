# Open connections of a domain

Lists the client connections each node holds for one domain right now, to see who is connected, over
what, and what each connection last asked for. The panel shows it under the domain's **Connections**
page.

| Route | Permission | Domain-limited token |
|---|---|---|
| `GET /api/domains/{name}/connections` | `stats: read` | own domains |

A connection belongs to a domain once it has sent a request for it. One whose TLS handshake chose the
domain and that has sent nothing yet is listed too. HTTP/2 and HTTP/3 connections may carry requests
for several names of one certificate; such a connection appears under each of those domains (up to
four), and `other_domains` names the rest.

## `GET /api/domains/{name}/connections`

| Query | Meaning |
|---|---|
| `filter` | Keeps rows whose client or peer address contains this text, such as `203.0.113.` or `2001:db8:` |

The panel asks its own node, when it serves traffic itself, and every worker. Each node answers with
at most 1000 rows (`limit`), sorted by client address and then oldest first; `total`, `addresses` and
`by_address` count every connection of the domain, whatever the filter. A worker on a release before
this route answers with an error for its node.

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/domains/shop.example/connections?filter=203.0.113."
```

```json
{
  "domain": "shop.example",
  "limit": 1000,
  "nodes": [
    {
      "node": "edge-1",
      "listing": {
        "total": 2, "matching": 1, "addresses": 2, "node_open": 57,
        "connections": [
          {
            "client": "203.0.113.7", "peer": "198.51.100.20:51544", "local_port": 443,
            "transport": "https", "protocol": "HTTP/2", "tls_version": "TLS 1.3",
            "sni": "shop.example", "ja4": "t13d1516h2_8daaf6152771_02713d6af862",
            "post_quantum": true, "age_ms": 81234, "idle_ms": 950, "requests": 41,
            "in_flight": 1, "sent_bytes": 1849230, "last_request": "GET /api/cart"
          }
        ],
        "by_address": [
          { "client": "203.0.113.7", "connections": 1, "requests": 41, "in_flight": 1 },
          { "client": "192.0.2.44", "connections": 1, "requests": 0, "in_flight": 0 }
        ]
      }
    },
    { "node": "https://10.0.0.12:9443", "error": "unknown route" }
  ]
}
```

| Field | Meaning |
|---|---|
| `total` | Connections of the domain on the node |
| `matching` | Of those, the ones `filter` kept, before the row cap |
| `addresses` | Distinct client addresses among `total` |
| `node_open` | Every client connection open on the node, for any domain |
| `client` | The client as the WAF sees it: from the PROXY header or a trusted forwarding header |
| `peer` | The TCP or UDP peer; a proxy or CDN when it differs from `client` |
| `transport` | `http`, `https` or `quic` |
| `protocol` | HTTP version of the last request; `null` before the first |
| `idle_ms` | Since the last request began, or since the connection opened |
| `in_flight` | Requests still being answered, streamed responses and WebSockets included |
| `sent_bytes` | Bytes written to the client so far (for QUIC, UDP payload bytes) |
| `last_request` | Method and path of the last request, without the query, cut at 200 characters |
