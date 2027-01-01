# TCP and UDP streams

Services other than websites, passed on to a backend. The fields of a stream are in
[configuration.md](../../configuration.md#tcp-and-udp-streams).

| Route | Permission |
|---|---|
| `GET /api/streams` | `settings: read` |
| `PUT /api/streams` | `settings: write` |

## `GET /api/streams`

`streams` as configured, `defaults` of a new one, `idle_timeout_secs` per protocol, and in `status` the
counters of this node (`node_id`) alone since it started. Other nodes report theirs in Prometheus
(`ditchddos_stream_connections_total` and others).

## `PUT /api/streams`

Replaces the list:

```json
{ "streams": [ { "name": "ssh", "protocol": "tcp", "bind": "0.0.0.0:2222", "backends": ["10.0.0.5:22"] } ] }
```

It applies at once. A stream that changed or went away ends its open connections; the others keep
theirs. Reply: the body of `GET /api/streams`. Errors: `422` for a stream that could not work, such as
a port another listener has.
