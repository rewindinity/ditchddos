# Backup and restore

Exports of the configuration, restore points kept on the panel node, and imports of either.

> **`backup: write` amounts to full control.** It can apply any configuration, including one that
> adds API tokens or changes the password, and it can download every secret. Grant it only where
> you would grant everything.

| Route | Permission |
|---|---|
| `GET /api/backup/config` | `backup: read`; `backup: write` with `redact=false` |
| `GET /api/backup/archive` | `backup: read`; `backup: write` with `redact=false` |
| `GET /api/backup/points` | `backup: read` |
| every other route on this page | `backup: write` |

## Exports

### `GET /api/backup/config`

Downloads `config.json` as `ditchddos-config.json` (`application/json`, `Content-Disposition:
attachment`).

| Query | Default | Meaning |
|---|---|---|
| `redact` | `true` | `false` includes passwords, keys, tokens and webhook URLs |

A redacted file shows each secret as `<redacted>`. Importing it keeps the secrets in force on the
node it is imported into.

### `GET /api/backup/archive`

Downloads `ditchddos-backup.tar.gz` (`application/gzip`): `config.json` and the synced files.

| Query | Default | Meaning |
|---|---|---|
| `redact` | `true` | As above |
| `sets` | `true` | Include IP and User-Agent sets |
| `templates` | `true` | Include templates |

```sh
curl -s -H "Authorization: Bearer $TOKEN" -o backup.tar.gz "$PANEL/api/backup/archive?sets=false"
```

## Restore points

Archives kept in `state/` on the panel node, made by hand or on a schedule. They are never redacted.

### `GET /api/backup/points`

```json
{
  "schedule": { "every_hours": 24, "keep": 14, "include_sets": true, "include_templates": true },
  "points": [ { "name": "1763262000-automatic.tar.gz", "created": 1763262000, "origin": "automatic", "bytes": 81233 } ],
  "next_automatic": 1763348400
}
```

`origin` is `automatic` or `manual`. `next_automatic` is `null` while the schedule is off.

### `POST /api/backup/points`

Makes a restore point now. No body. Reply: the body of `GET /api/backup/points`.

### `PUT /api/backup/schedule`

| Field | Default | Meaning |
|---|---|---|
| `every_hours` | `0` | `0` turns the timer off; at most a year |
| `keep` | `14` | 1 to 365 automatic points; the oldest go first. Manual points stay until deleted |
| `include_sets` | `true` | |
| `include_templates` | `true` | |

Reply: the body of `GET /api/backup/points`.

### `GET /api/backup/points/{name}`

Downloads one restore point as `ditchddos-restore-point.tar.gz`. Errors: `404` no such point.

### `DELETE /api/backup/points/{name}`

Reply: the body of `GET /api/backup/points`.

## Imports

An import takes a `config.json` or an archive from `GET /api/backup/archive`, checks it as a save
would, and then either shows the differences (`preview`) or applies them (`apply`).

| Route | Source |
|---|---|
| `POST /api/backup/preview` | The request body: JSON or gzip, at most 128 MiB |
| `POST /api/backup/apply` | The request body |
| `POST /api/backup/points/{name}/preview` | A restore point |
| `POST /api/backup/points/{name}/apply` | A restore point |

| Query | Default | Meaning |
|---|---|---|
| `keep_node` | `true` | Keep what belongs to this machine: node ID, role, cluster, panel (account and API tokens included), metrics, logging, node cache, bind addresses, reports, notification channels, XDP pin directory and node limits |

Redacted secrets in the import are replaced with the ones in force here. Tokens whose digest was
redacted are kept only if a token with the same id exists here.

### Preview reply

```json
{
  "changes": [ { "path": "domains[shop.example].waf.rate_limit.enabled", "before": "true", "after": "false" } ],
  "files": [ { "kind": "malicious", "name": "local-blocklist.cidr", "status": "changed" } ],
  "redacted_secrets_kept": true
}
```

`files[].status` is `new`, `same` or `changed`.

### Apply reply

```json
{ "files": [ "…written files…" ] }
```

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" --data-binary @backup.tar.gz \
  "$PANEL/api/backup/preview"
```

Errors: `413` too large; `422` not JSON or gzip, no `config.json` in the archive, or a configuration
that fails validation (the message names the field).
