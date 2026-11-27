# Activity log

Every change made through the panel or the API is recorded: configuration edits with a field-by-field
diff, bans, flushes, sign-ins, imports, feed runs, Under Attack switches and account changes. With a
telemetry database the log is kept in PostgreSQL (`panel_activity`) and in a capped file on the panel
node; without one, in the file alone. The file copy means a changed database cannot hide later
entries.

Permission: **`activity: read`**.

## `GET /api/activity`

Newest first.

| Query | Default | Meaning |
|---|---|---|
| `before` | none | An entry `id`; returns older entries, for paging |
| `limit` | `100` | 1 to 500 |

```json
{
  "entries": [
    {
      "id": 1882,
      "at": 1763294811,
      "kind": "config",
      "actor": "203.0.113.40",
      "summary": "Changed shop.example (API token deploy script)",
      "changes": [
        { "path": "domains[shop.example].waf.rate_limit.soft_limit_requests", "before": "100", "after": "60" }
      ]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `kind` | `config`, `ban`, `unban`, `flush`, `sign_in`, `sign_in_failed`, `sign_out`, `sessions`, `import`, `api_key`, `feed`, `under_attack`, `account` |
| `actor` | The source address of the request, or `null` for the node's own jobs |
| `summary` | One sentence. A change made with an API token ends in `(API token <name>)` |
| `changes` | Up to 30 changed fields, values cut to 120 characters. Secrets appear as `<redacted>` |

Errors: `502` the database failed.

## Polling for changes

To follow the log from a bot, remember the highest `id` you have seen and read the first page again
every few seconds; entries above that `id` are new.

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/activity?limit=20" \
  | jq --argjson seen 1882 '.entries[] | select(.id > $seen) | .summary'
```
