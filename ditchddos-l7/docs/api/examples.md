# Examples

Each example takes the panel origin and a token from the environment:

```sh
export PANEL=https://panel.example.com:8998
export TOKEN=ddp_3f9a1c0b7d2e.6b1e…
```

If the panel uses its self-signed certificate, give clients that certificate as a trust anchor
(`curl --cacert panel.pem`, `requests.get(..., verify="panel.pem")`) rather than turning
verification off.

## Choosing permissions

| Integration | `permissions` | Limits |
|---|---|---|
| Grafana or status page reading traffic | `{ "stats": "read" }` | `networks`: the dashboard host |
| Deploy script purging the cache | `{ "cache": "write" }` | `domains`: the sites it deploys |
| Customer portal for one site | `{ "domains": "write", "cache": "write", "certificates": "read", "stats": "read" }` | `domains`: that site |
| Discord bot for the on-call team | `{ "stats": "read", "under_attack": "write", "bans": "write", "cache": "write" }` | `networks`: the bot's host |
| Certificate monitor | `{ "certificates": "read" }` | |
| Configuration as code (full sync) | every area `write` except `backup` | `networks`: the CI runners |

## curl

```sh
# What may this token do?
curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/token" | jq .permissions

# Requests and blocks over the last 6 hours.
curl -s -H "Authorization: Bearer $TOKEN" "$PANEL/api/overview?hours=6" | jq .summary

# The last 20 blocked requests to shop.example.
curl -s -H "Authorization: Bearer $TOKEN" \
  "$PANEL/api/logs?domain=shop.example&action=drop&limit=20" | jq '.rows[] | {client_ip, url_path, matched_rule_id}'

# Ban an address for a day.
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"198.51.100.7","duration_secs":86400,"note":"scraper"}' "$PANEL/api/bans"

# Purge one path after a deploy.
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"prefixes":["/assets/"]}' "$PANEL/api/domains/shop.example/purge"
```

## Python client

A minimal client with `requests` that turns refusals into exceptions carrying the panel's message.

```python
import os
import requests


class DitchError(Exception):
    def __init__(self, status, message):
        super().__init__(f"{status}: {message}")
        self.status = status


class Ditch:
    def __init__(self, panel=None, token=None, verify=True):
        self.panel = (panel or os.environ["PANEL"]).rstrip("/")
        self.session = requests.Session()
        self.session.headers["Authorization"] = f"Bearer {token or os.environ['TOKEN']}"
        self.session.verify = verify

    def call(self, method, path, json=None, params=None, data=None):
        reply = self.session.request(
            method, f"{self.panel}/api/{path}", json=json, params=params, data=data, timeout=30
        )
        if not reply.ok:
            try:
                message = reply.json()["error"]
            except ValueError:
                message = reply.text
            raise DitchError(reply.status_code, message)
        return reply.json() if reply.content else None

    def domain(self, name):
        return self.call("GET", f"domains/{name}")

    def edit_domain(self, name, change):
        """Read, change and write back, retrying when someone else saved in between."""
        for _ in range(3):
            view = self.domain(name)
            domain = view["domain"]
            change(domain)
            try:
                return self.call(
                    "PUT", f"domains/{name}", json={"domain": domain, "revision": view["revision"]}
                )
            except DitchError as err:
                if err.status != 409:
                    raise
        raise DitchError(409, "the domain kept changing")


ditch = Ditch()
print(ditch.call("GET", "token")["permissions"])

# Tighten the login rate limit of one domain.
def stricter_login(domain):
    rules = domain["waf"]["rate_limit"]["path_rules"]
    rules[:] = [rule for rule in rules if rule["id"] != "login"]
    rules.append({
        "id": "login", "match_type": "exact", "pattern": "/login", "window_secs": 60,
        "soft_limit_requests": 5, "soft_limit_action": "challenge",
        "hard_limit_requests": 20, "hard_limit_ban_secs": 3600,
    })

ditch.edit_domain("shop.example", stricter_login)
```

## Discord bot

A bot for the on-call channel with `discord.py` 2.x and the client above. Give it a token with
`stats: read`, `under_attack: write`, `bans: write` and `cache: write`, limited to the bot host's
address. Restrict who can run the commands with Discord's own command permissions.

```python
import os
import discord
from discord import app_commands

from ditch import Ditch, DitchError  # the client above

ditch = Ditch()
intents = discord.Intents.default()
bot = discord.Client(intents=intents)
tree = app_commands.CommandTree(bot)

DURATIONS = {"15m": 900, "1h": 3600, "6h": 21600, "1d": 86400}


def describe(err):
    return f"DitchDDoS refused: {err}"


@tree.command(description="Traffic of the last hour")
async def status(interaction: discord.Interaction, domain: str | None = None):
    params = {"hours": 1}
    if domain:
        params["domain"] = domain
    try:
        overview = ditch.call("GET", "overview", params=params)
    except DitchError as err:
        await interaction.response.send_message(describe(err), ephemeral=True)
        return
    summary = overview["summary"] or {}
    await interaction.response.send_message(
        f"Requests: {summary.get('total', 0):,} · blocked: {summary.get('drop', 0) + summary.get('fulldrop', 0):,}"
        f" · challenged: {summary.get('challenge', 0):,} · XDP bans: {overview['xdp']['banned']:,}"
    )


@tree.command(description="Switch Under Attack mode for a domain")
@app_commands.choices(mode=[app_commands.Choice(name=m, value=m) for m in ("on", "off", "auto")])
async def shield(interaction: discord.Interaction, domain: str, mode: app_commands.Choice[str],
                 duration: str | None = None):
    body = {"mode": mode.value}
    if duration and mode.value != "auto":
        body["for_secs"] = DURATIONS.get(duration, 3600)
    try:
        ditch.call("POST", f"domains/{domain}/under-attack", json=body)
    except DitchError as err:
        await interaction.response.send_message(describe(err), ephemeral=True)
        return
    await interaction.response.send_message(f"Under Attack mode for {domain}: {mode.value}")


@tree.command(description="Ban an address or subnet")
async def ban(interaction: discord.Interaction, target: str, duration: str = "1d", note: str = ""):
    body = {
        "target": target,
        "duration_secs": DURATIONS.get(duration, 86400),
        "note": f"{interaction.user}: {note}"[:512],
    }
    try:
        ditch.call("POST", "bans", json=body)
    except DitchError as err:
        await interaction.response.send_message(describe(err), ephemeral=True)
        return
    await interaction.response.send_message(f"Banned {target} for {duration}")


@tree.command(description="Lift a ban")
async def unban(interaction: discord.Interaction, target: str):
    try:
        result = ditch.call("DELETE", f"bans/{target}")
    except DitchError as err:
        await interaction.response.send_message(describe(err), ephemeral=True)
        return
    await interaction.response.send_message(
        f"Lifted {target}" if result["removed"] else f"{target} was not banned"
    )


@tree.command(description="Purge the cache of a domain")
async def purge(interaction: discord.Interaction, domain: str, prefix: str | None = None):
    body = {"prefixes": [prefix]} if prefix else {}
    try:
        nodes = ditch.call("POST", f"domains/{domain}/purge", json=body)
    except DitchError as err:
        await interaction.response.send_message(describe(err), ephemeral=True)
        return
    failed = [node["node"] for node in nodes if node["error"]]
    await interaction.response.send_message(
        f"Purged {domain} on {len(nodes) - len(failed)} nodes" + (f"; failed: {', '.join(failed)}" if failed else "")
    )


@bot.event
async def on_ready():
    granted = ditch.call("GET", "token")["permissions"]
    print(f"Signed in as {bot.user}; DitchDDoS permissions: {granted}")
    await tree.sync()


bot.run(os.environ["DISCORD_TOKEN"])
```

The bot's changes show in the activity log with the bot's address and `(API token <name>)`, and its
ban notes name the Discord user.

## Watching for attacks

To post attacks to a channel, the simplest route is a Discord webhook channel in the panel
([notifications.md](general/notifications.md)). To react to them in your own code, poll
`GET /api/reports` for reports whose `ended_at` is `null`:

```python
import time

seen = set()
while True:
    for report in ditch.call("GET", "reports")["reports"]:
        if report["ended_at"] is None and report["id"] not in seen:
            seen.add(report["id"])
            print("attack on", report["domain"] or report["nodes"], "peak", report["peak"]["rps"], "rps")
    time.sleep(15)
```

An open attack's report is saved every 30 seconds, so it appears in the list within half a minute.
This needs `reports: read`.
