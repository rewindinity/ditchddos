import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { compact, count, dateTime, duration, layerName } from "../format.js";
import {
  button,
  editor,
  empty,
  field,
  header,
  input,
  notice,
  numberInput,
  section,
  select,
  statusDot,
  table,
  textarea,
  toast,
  toggle,
} from "../ui.js";
import { LANGUAGES, t, tn } from "../i18n.js";

const EVENTS = [
  ["attack_l7", t("Attacks on a domain")],
  ["attack_l3", t("Packet floods at L3")],
  ["cert_renewal_failed", t("A certificate renewal failed")],
  ["cert_expiring", t("A certificate is about to expire")],
  ["node_down", t("A worker stopped syncing")],
  ["cluster_sync", t("A cluster node needs attention: a held push, another release, an ending certificate")],
  ["xdp_not_enforced", t("XDP stopped dropping packets")],
  ["telemetry_down", t("The statistics database is unreachable")],
  ["feed_update_failed", t("An IP set feed stopped updating")],
  ["feed_held", t("A feed update shrank the list and waits for review")],
  ["under_attack_on", t("Under Attack mode turned on")],
  ["under_attack_off", t("Under Attack mode turned off")],
];
const MODES = [["baseline", t("Above normal traffic")], ["fixed", t("Above fixed thresholds")]];
const DOMAIN_EVENTS = ["attack_l7", "cert_renewal_failed", "cert_expiring", "under_attack_on", "under_attack_off"];
const PRIORITIES = [["min", t("Min")], ["low", t("Low")], ["default", t("Default")], ["high", t("High")], ["urgent", t("Urgent")]];
const NTFY_AUTH = [["none", t("None")], ["token", t("Access token")], ["basic", t("Username and password")]];
const SMTP_TLS = [["starttls", "STARTTLS"], ["tls", "TLS"], ["none", t("None (local relay only)")]];
const SMTP_PORTS = { starttls: 587, tls: 465, none: 25 };

const parseList = (text) => text.split(/[\s,]+/).map((part) => part.trim()).filter(Boolean);

const KINDS = {
  discord: {
    label: "Discord",
    list: "webhooks",
    fresh: (domains, events) => ({ name: "", events, domains, mentions: [], url_set: false }),
    fields: discordFields,
    payload: (hook) => ({
      name: hook.name.trim(),
      webhook_url: hook.webhook_url || undefined,
      previous_name: hook.saved_name ?? undefined,
      events: hook.events,
      domains: hook.domains ?? [],
      mentions: hook.mentions ?? [],
      language: hook.language || null,
    }),
  },
  ntfy: {
    label: "ntfy",
    list: "ntfy",
    fresh: (domains, events) => ({
      name: "", server_url: "https://ntfy.sh", topic: "", auth: "none", username: null,
      token_set: false, password_set: false, priority: "high", tags: [], events, domains,
    }),
    fields: ntfyFields,
    payload: (ntfy) => ({
      name: ntfy.name.trim(),
      previous_name: ntfy.saved_name ?? undefined,
      server_url: ntfy.server_url.trim(),
      topic: ntfy.topic.trim(),
      auth: ntfy.auth,
      access_token: ntfy.access_token || undefined,
      username: ntfy.auth === "basic" ? ntfy.username ?? undefined : undefined,
      password: ntfy.password || undefined,
      priority: ntfy.priority,
      tags: ntfy.tags ?? [],
      events: ntfy.events,
      domains: ntfy.domains ?? [],
      language: ntfy.language || null,
    }),
  },
  email: {
    label: t("Email"),
    list: "email",
    fresh: (domains, events) => ({
      name: "", smtp_host: "", smtp_port: 587, tls: "starttls", username: null, password_set: false,
      from: "", to: [], events, domains,
    }),
    fields: emailFields,
    payload: (email) => ({
      name: email.name.trim(),
      previous_name: email.saved_name ?? undefined,
      smtp_host: email.smtp_host.trim(),
      smtp_port: Number(email.smtp_port),
      tls: email.tls,
      username: email.username || undefined,
      password: email.password || undefined,
      from: email.from.trim(),
      to: email.to ?? [],
      events: email.events,
      domains: email.domains ?? [],
      language: email.language || null,
    }),
  },
  slack: {
    label: "Slack",
    list: "slack",
    fresh: (domains, events) => ({ name: "", url_set: false, mentions: [], events, domains }),
    fields: slackFields,
    payload: (slack) => ({
      name: slack.name.trim(),
      previous_name: slack.saved_name ?? undefined,
      webhook_url: slack.webhook_url || undefined,
      mentions: slack.mentions ?? [],
      events: slack.events,
      domains: slack.domains ?? [],
      language: slack.language || null,
    }),
  },
  matrix: {
    label: "Matrix",
    list: "matrix",
    fresh: (domains, events) => ({ name: "", homeserver_url: "https://matrix.org", room_id: "", token_set: false, mentions: [], events, domains }),
    fields: matrixFields,
    payload: (matrix) => ({
      name: matrix.name.trim(),
      previous_name: matrix.saved_name ?? undefined,
      homeserver_url: matrix.homeserver_url.trim(),
      access_token: matrix.access_token || undefined,
      room_id: matrix.room_id.trim(),
      mentions: matrix.mentions ?? [],
      events: matrix.events,
      domains: matrix.domains ?? [],
      language: matrix.language || null,
    }),
  },
  webhook: {
    label: t("Webhook"),
    list: "generic_webhooks",
    fresh: (domains, events) => ({ name: "", url_set: false, method: "POST", header_names: [], secret_set: false, events, domains }),
    fields: webhookFields,
    payload: (hook) => ({
      name: hook.name.trim(),
      previous_name: hook.saved_name ?? undefined,
      url: hook.url || undefined,
      method: hook.method,
      headers: hook.headers ?? undefined,
      secret: hook.secret || undefined,
      clear_secret: hook.clear_secret || undefined,
      events: hook.events,
      domains: hook.domains ?? [],
      language: hook.language || null,
    }),
  },
};

const secret = (isSet, placeholder) => ({
  type: "password",
  autocomplete: "off",
  placeholder: isSet ? t("Saved. Leave empty to keep it.") : placeholder,
});

function domainChoice(channel, domainNames, touch) {
  const summary = el("summary");
  const label = () => {
    const chosen = channel.domains ?? [];
    summary.textContent = chosen.length === 0 ? t("Every domain") : chosen.join(", ");
  };
  label();
  const known = [...new Set([...domainNames, ...(channel.domains ?? [])])].sort();
  return field(t("Domains"), el(
    "details.ua-limits",
    summary,
    el("p.hint", t("Leave all off for every domain. Node events, such as a worker going down, always go out.")),
    el(
      "div.toggle-list",
      known.map((name) => toggle((channel.domains ?? []).includes(name), (on) => {
        const chosen = new Set(channel.domains ?? []);
        if (on) chosen.add(name);
        else chosen.delete(name);
        channel.domains = [...chosen].sort();
        label();
        touch();
      }, name)),
    ),
  ));
}

function discordFields(hook, touch) {
  return [
    field(t("Webhook URL"), input("", (value) => { hook.webhook_url = value; touch(); }, secret(hook.url_set, "https://discord.com/api/webhooks/…"))),
    field(t("Mentions"), input((hook.mentions ?? []).join(" "), (value) => { hook.mentions = parseList(value); touch(); }, {
      class: "input mono",
      placeholder: "<@&ROLE_ID> <@USER_ID>",
    }), t("Pinged when an attack starts or an alert fires. A role as <@&ID>, a user as <@ID>.")),
  ];
}

function ntfyFields(ntfy, touch) {
  const auth = el("div.field-grid");
  const drawAuth = () => {
    auth.replaceChildren(
      ...(ntfy.auth === "token"
        ? [field(t("Access token"), input("", (value) => { ntfy.access_token = value.trim(); touch(); }, { ...secret(ntfy.token_set, "tk_…"), class: "input mono" }))]
        : ntfy.auth === "basic"
          ? [
              field(t("Username"), input(ntfy.username ?? "", (value) => { ntfy.username = value.trim() || null; touch(); }, { autocomplete: "off" })),
              field(t("Password"), input("", (value) => { ntfy.password = value; touch(); }, secret(ntfy.password_set, t("Password")))),
            ]
          : []),
    );
  };
  drawAuth();
  return [
    field(t("Server"), input(ntfy.server_url, (value) => { ntfy.server_url = value; touch(); }, { class: "input mono", placeholder: "https://ntfy.sh" })),
    field(t("Topic"), input(ntfy.topic, (value) => { ntfy.topic = value; touch(); }, { class: "input mono", required: true }), t("Anyone who knows a topic on ntfy.sh can read it; pick a hard one to guess, or protect it.")),
    field(t("Priority"), select(ntfy.priority, PRIORITIES, (value) => { ntfy.priority = value; touch(); }), t("For attacks starting and alerts. Other messages go out at most at Default.")),
    field(t("Tags"), input((ntfy.tags ?? []).join(", "), (value) => { ntfy.tags = value.split(",").map((tag) => tag.trim()).filter(Boolean); touch(); }, { placeholder: "shield, prod" })),
    field(t("Sign in"), select(ntfy.auth, NTFY_AUTH, (value) => { ntfy.auth = value; drawAuth(); touch(); })),
    auth,
  ];
}

function emailFields(email, touch) {
  const port = numberInput(email.smtp_port, (value) => { email.smtp_port = value; touch(); }, { min: 1, max: 65535 });
  return [
    field(t("SMTP server"), input(email.smtp_host, (value) => { email.smtp_host = value.trim(); touch(); }, { class: "input mono", placeholder: "smtp.example.com" })),
    field(t("Encryption"), select(email.tls, SMTP_TLS, (value) => {
      if (Number(email.smtp_port) === SMTP_PORTS[email.tls]) {
        email.smtp_port = SMTP_PORTS[value];
        port.value = String(email.smtp_port);
      }
      email.tls = value;
      touch();
    }), t("None sends in clear, so the panel takes it only for a relay on this host when it signs in.")),
    field(t("Port"), port),
    field(t("Username"), input(email.username ?? "", (value) => { email.username = value.trim() || null; touch(); }, { autocomplete: "off", placeholder: t("None") })),
    field(t("Password"), input("", (value) => { email.password = value; touch(); }, secret(email.password_set, t("Password")))),
    field(t("From"), input(email.from, (value) => { email.from = value; touch(); }, { placeholder: "DitchDDoS <alerts@example.com>" })),
    field(t("To"), input((email.to ?? []).join(", "), (value) => { email.to = parseList(value); touch(); }, { placeholder: "oncall@example.com, ops@example.com" })),
  ];
}

function slackFields(slack, touch) {
  return [
    field(t("Webhook URL"), input("", (value) => { slack.webhook_url = value.trim(); touch(); }, { ...secret(slack.url_set, "https://hooks.slack.com/services/…"), class: "input mono" })),
    field(t("Mentions"), input((slack.mentions ?? []).join(" "), (value) => { slack.mentions = parseList(value); touch(); }, { class: "input mono", placeholder: "<@U012AB3CD> <!subteam^S01> <!here>" }), t("Pinged with attacks and alerts.")),
  ];
}

function matrixFields(matrix, touch) {
  return [
    field(t("Homeserver"), input(matrix.homeserver_url, (value) => { matrix.homeserver_url = value; touch(); }, { class: "input mono", placeholder: "https://matrix.org" })),
    field(t("Room ID"), input(matrix.room_id, (value) => { matrix.room_id = value; touch(); }, { class: "input mono", placeholder: "!abcdef:matrix.org" })),
    field(t("Access token"), input("", (value) => { matrix.access_token = value.trim(); touch(); }, { ...secret(matrix.token_set, "syt_…"), class: "input mono" }), t("Of an account that has joined the room.")),
    field(t("Mentions"), input((matrix.mentions ?? []).join(" "), (value) => { matrix.mentions = parseList(value); touch(); }, { class: "input mono", placeholder: "@admin:matrix.org" })),
  ];
}

const METHODS = [["POST", "POST"], ["PUT", "PUT"]];

function webhookFields(hook, touch) {
  const headerText = (hook.header_names ?? []).map((name) => `${name}: `).join("\n");
  return [
    field(t("URL"), input("", (value) => { hook.url = value.trim(); touch(); }, { ...secret(hook.url_set, "https://siem.example.com/ingest"), class: "input mono" })),
    field(t("Method"), select(hook.method, METHODS, (value) => { hook.method = value; touch(); })),
    field(t("Headers"), textarea(headerText, (value) => {
      hook.headers = Object.fromEntries(
        value.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => {
          const at = line.indexOf(":");
          return at < 0 ? [line, ""] : [line.slice(0, at).trim(), line.slice(at + 1).trim()];
        }),
      );
      touch();
    }, { class: "input mono", rows: 2, placeholder: "Authorization: Bearer …" }), t("One per line. A header left without a value keeps the saved one.")),
    field(t("Signing secret"), input("", (value) => { hook.secret = value; hook.clear_secret = false; touch(); }, secret(hook.secret_set, t("None"))),
      t("Signs each request with X-Ditch-Signature, an HMAC-SHA256 of the X-Ditch-Timestamp and the body.")),
  ];
}

function channelCard(kind, channel, remove, touch, domainNames) {
  const spec = KINDS[kind];
  const events = el(
    "div.toggle-list",
    EVENTS.map(([key, label]) =>
      toggle(channel.events.includes(key), (on) => {
        channel.events = on ? [...channel.events, key] : channel.events.filter((event) => event !== key);
        touch();
      }, label),
    ),
  );
  const saved = channel.saved_name;
  return el(
    "div.webhook",
    el("p.channel-kind", spec.label, saved ? el("span.hint", saved) : null),
    el(
      "div.field-grid",
      field(t("Name"), input(channel.name, (value) => { channel.name = value; touch(); }, { required: true })),
      ...spec.fields(channel, touch),
    ),
    domainChoice(channel, domainNames, touch),
    field(t("Language"), select(channel.language ?? "", [["", t("As for every channel")], ...LANGUAGES.map(({ code, name }) => [code, name])], (value) => {
      channel.language = value || null;
      touch();
    })),
    field(t("Events"), events),
    el(
      "div.table-tools",
      saved
        ? button(t("Send test"), async () => {
            const [delivery] = await api.testNotifications(kind, saved);
            if (delivery?.error) toast(t("{channel}: {error}", { channel: saved, error: delivery.error }), "bad");
            else toast(t("Sent a test to {saved}", { saved }));
          }, { name: "bx-send" })
        : el("span.hint", t("Save it to send a test.")),
      el("div.table-tools-end", button(t("Remove"), remove, { kind: "danger", name: "bx-trash" })),
    ),
  );
}

function thresholds(detection, domains, touch) {
  const set = (key, scale = 1) => (value) => {
    detection[key] = value * scale;
    touch();
  };
  const overrides = el("div");
  const drawOverrides = () => {
    const names = Object.keys(detection.overrides).sort();
    const unused = domains.filter((name) => !(name in detection.overrides));
    overrides.replaceChildren(
      names.length === 0
        ? el("p.hint", t("Every domain uses the thresholds above."))
        : table(
            [
              { title: t("Domain"), cell: (name) => el("strong", name) },
              {
                title: t("Detect"),
                cell: (name) => select(detection.overrides[name].mode ?? "", [["", t("As above")], ...MODES], (value) => {
                  detection.overrides[name].mode = value || null;
                  touch();
                }, { "aria-label": t("Mode for {name}", { name }) }),
              },
              {
                title: t("At least (req/s)"),
                cell: (name) => input(detection.overrides[name].min_rps ?? "", (value) => {
                  detection.overrides[name].min_rps = value.trim() === "" ? null : Number(value);
                  touch();
                }, { type: "number", min: 0, placeholder: String(detection.min_rps), "aria-label": t("Minimum rate for {name}", { name }) }),
              },
              {
                title: t("Times normal"),
                cell: (name) => input(detection.overrides[name].baseline_multiplier ?? "", (value) => {
                  detection.overrides[name].baseline_multiplier = value.trim() === "" ? null : Number(value);
                  touch();
                }, { type: "number", min: 0, step: "0.1", placeholder: String(detection.baseline_multiplier), "aria-label": t("Multiplier for {name}", { name }) }),
              },
              {
                title: "",
                cell: (name) => button("", async () => {
                  delete detection.overrides[name];
                  drawOverrides();
                  touch();
                }, { name: "bx-x", title: t("Remove the override of {name}", { name }), kind: "quiet" }),
              },
            ],
            names,
            { rowKey: (name) => name },
          ),
      unused.length > 0 &&
        select("", [["", t("Override a domain")], ...unused.map((name) => [name, name])], (value) => {
          if (!value) return;
          detection.overrides[value] = {};
          drawOverrides();
          touch();
        }, { "aria-label": t("Override a domain") }),
    );
  };
  drawOverrides();

  return section(
    t("Attack detection"),
    t("Every node detects on its own; the panel merges what they report and posts one incident."),
    el(
      "div.field-grid",
      field(t("Detect"), select(detection.mode, MODES, set("mode"))),
      field(t("At least (requests/s)"), numberInput(detection.min_rps, set("min_rps"))),
      field(t("Times normal traffic"), numberInput(detection.baseline_multiplier, set("baseline_multiplier"), { step: "0.1" })),
      field(t("Blocked share that counts (%)"), numberInput(Math.round(detection.blocked_ratio * 100), set("blocked_ratio", 0.01)), t("Of the requests the WAF blocked or challenged.")),
      field(t("L3 drops that count (packets/s)"), numberInput(detection.xdp_min_pps, set("xdp_min_pps"))),
      field(t("Starts after (seconds)"), numberInput(detection.start_after_secs, set("start_after_secs"))),
      field(t("Ends after (seconds)"), numberInput(detection.end_after_secs, set("end_after_secs"))),
      field(t("Update the message every (seconds)"), numberInput(detection.update_every_secs, set("update_every_secs"))),
    ),
    el("h3.subhead", t("Per-domain alert thresholds")),
    overrides,
  );
}

function top(list, label) {
  if (!list?.length) return null;
  return el("div", el("span.hint", t("{label}: ", { label })), list.slice(0, 3).map((hitter) => `${hitter.key} (${compact(hitter.count)})`).join(", "));
}

function incidentsSection(incidents) {
  return section(
    t("Recent incidents"),
    t("Kept by the panel since it started."),
    incidents.length === 0
      ? empty(t("No incidents"))
      : table(
          [
            {
              title: t("Started"),
              cell: (incident) => el("div", dateTime(incident.started_at), el("div.hint", incident.ended_at ? t("lasted {duration}", { duration: duration(incident.ended_at - incident.started_at) }) : "")),
            },
            {
              title: t("State"),
              cell: (incident) => (incident.ended_at ? statusDot("idle", t("Ended")) : statusDot("bad", t("Ongoing"))),
            },
            {
              title: t("What"),
              cell: (incident) => el(
                "div",
                el("strong", incident.kind === "l3" ? t("Packet flood") : incident.domain ?? t("Attack")),
                el("div.hint", t("{layer}, on {nodes}", { layer: layerName(incident.layer), nodes: incident.nodes.join(", ") })),
              ),
            },
            {
              title: t("Peak"),
              cell: (incident) => (incident.kind === "l3"
                ? t("{rate} packets/s", { rate: compact(incident.peak.pps) })
                : t("{rate} req/s, {blocked} blocked", { rate: compact(incident.peak.rps), blocked: compact(incident.peak.blocked_rps) })),
            },
            {
              title: t("Summary"),
              cell: (incident) => el(
                "div.incident-summary",
                incident.kind === "l3"
                  ? el("div", tn(incident.totals.dropped_packets, "{n} packet dropped", "{n} packets dropped"))
                  : el("div", t("Requests: {requests}, blocked: {blocked}, bans: {bans}", { requests: count(incident.totals.requests), blocked: count(incident.totals.blocked), bans: count(incident.totals.bans) })),
                top(incident.top.ips, t("Addresses")),
                top(incident.top.countries, t("Countries")),
                top(incident.top.asns, t("Networks")),
                top(incident.top.rules, t("Rules")),
                top(incident.top.presets, t("Presets")),
              ),
            },
          ],
          incidents,
          { rowKey: (incident) => String(incident.id) },
        ),
  );
}

export async function render(root) {
  let data;
  let domains = [];
  try {
    [data, domains] = await Promise.all([api.notifications(), api.domains()]);
  } catch (err) {
    root.append(notice("bad", t("Notifications could not be loaded"), err.message));
    return null;
  }
  const body = el("div");
  const domainNames = domains.map(({ domain }) => domain.domain);
  let draft;

  const form = editor(async () => {
    const payload = { attack_detection: draft.attack_detection, language: draft.language };
    for (const [kind, spec] of Object.entries(KINDS)) payload[spec.list] = draft[spec.list].map(spec.payload);
    data = await api.updateNotifications(payload);
    toast(t("Notifications saved"));
    // The controls hold the previous object, so a later edit would never reach this one.
    draw();
  });

  function draw() {
    draft = structuredClone(data);
    for (const spec of Object.values(KINDS)) for (const channel of draft[spec.list]) channel.saved_name = channel.name;
    const global = Object.fromEntries(Object.keys(KINDS).map((kind) => [kind, el("div.webhooks")]));
    const scoped = el("div.webhooks");
    let adding = "";
    let addingKind = "discord";

    const drawChannels = () => {
      const card = (kind) => (channel) => channelCard(kind, channel, async () => {
        draft[KINDS[kind].list] = draft[KINDS[kind].list].filter((other) => other !== channel);
        drawChannels();
        form.touch();
      }, form.touch, domainNames);
      const perDomain = [];
      for (const [kind, spec] of Object.entries(KINDS)) {
        const list = draft[spec.list];
        const everywhere = list.filter((channel) => !(channel.domains ?? []).length);
        perDomain.push(...list.filter((channel) => (channel.domains ?? []).length).map(card(kind)));
        clear(global[kind]).append(
          ...(everywhere.length === 0
            ? [el("p.hint", t("No {label} channel for every domain.", { label: spec.label }))]
            : everywhere.map(card(kind))),
        );
      }
      clear(scoped).append(...(perDomain.length === 0 ? [el("p.hint", t("No domain has a channel of its own."))] : perDomain));
    };
    drawChannels();

    const addButton = (kind, label) => button(label, async () => {
      draft[KINDS[kind].list].push(KINDS[kind].fresh([], EVENTS.map(([key]) => key)));
      drawChannels();
      form.touch();
    }, { name: "bx-plus" });

    clear(body).append(
      section(
        t("Alert language"),
        t("What every channel's messages are written in. A channel can pick its own."),
        field(t("Language"), select(draft.language, LANGUAGES.map(({ code, name }) => [code, name]), (value) => {
          draft.language = value;
          form.touch();
        })),
      ),
      section(
        t("Discord webhooks"),
        t("Every event from every domain: L7 and L3 attacks starting and ending, certificates, Under Attack mode, nodes and feeds. Attack messages are edited in place while they last."),
        global.discord,
        addButton("discord", t("Add webhook")),
      ),
      section(
        t("ntfy push"),
        t("Push notifications to phones and desktops through ntfy.sh or your own ntfy server. An attack sends its start and its summary."),
        global.ntfy,
        addButton("ntfy", t("Add ntfy topic")),
      ),
      section(
        t("Email"),
        t("Alerts by SMTP. An attack sends its start and its summary."),
        global.email,
        addButton("email", t("Add email channel")),
      ),
      section(
        "Slack",
        t("Messages with the same sections as Discord, through a Slack incoming webhook."),
        global.slack,
        addButton("slack", t("Add Slack webhook")),
      ),
      section(
        "Matrix",
        t("Messages to a Matrix room. A retry never posts the same message twice."),
        global.matrix,
        addButton("matrix", t("Add Matrix room")),
      ),
      section(
        t("Webhooks"),
        t("A JSON document to any address, for a SIEM or your own automation, optionally signed."),
        global.webhook,
        addButton("webhook", t("Add webhook")),
      ),
      section(
        t("Per-domain channels"),
        t("A channel of its own for one domain or a few, such as the team that runs it. Their attack thresholds are set below."),
        scoped,
        el(
          "div.table-tools",
          select("", [["", t("Pick a domain")], ...domainNames.map((name) => [name, name])], (value) => { adding = value; }, { "aria-label": t("Domain for the new channel") }),
          select(addingKind, Object.entries(KINDS).map(([kind, spec]) => [kind, spec.label]), (value) => { addingKind = value; }, { "aria-label": t("Kind of the new channel") }),
          button(t("Add channel for this domain"), async () => {
            if (!adding) {
              toast(t("Pick a domain first."), "bad");
              return;
            }
            const channel = KINDS[addingKind].fresh([adding], [...DOMAIN_EVENTS]);
            channel.name = adding;
            draft[KINDS[addingKind].list].push(channel);
            drawChannels();
            form.touch();
          }, { name: "bx-plus" }),
        ),
      ),
      thresholds(draft.attack_detection, domainNames, form.touch),
      incidentsSection(data.incidents),
    );
  }

  form.onDiscard(() => {
    form.clean();
    draw();
  });
  draw();
  root.append(header(t("Notifications"), t("Where attacks and failures are reported, by Discord, Slack, Matrix, ntfy, email or a webhook, for every domain or for one.")), body, form.bar);
  return () => form.clean();
}
