import { api } from "../api.js";
import { clear, el } from "../dom.js";
import { compact, count, dateTime, duration } from "../format.js";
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
  toast,
  toggle,
} from "../ui.js";

const EVENTS = [
  ["attack_l7", "Attacks on a domain"],
  ["attack_l3", "Packet floods at L3"],
  ["cert_renewal_failed", "A certificate renewal failed"],
  ["cert_expiring", "A certificate is about to expire"],
  ["node_down", "A worker stopped syncing"],
  ["xdp_not_enforced", "XDP stopped dropping packets"],
  ["telemetry_down", "The statistics database is unreachable"],
  ["feed_update_failed", "An IP set feed stopped updating"],
  ["feed_held", "A feed update shrank the list and waits for review"],
  ["under_attack_on", "Under Attack mode turned on"],
  ["under_attack_off", "Under Attack mode turned off"],
];
const MODES = [["baseline", "Above normal traffic"], ["fixed", "Above fixed thresholds"]];
const DOMAIN_EVENTS = ["attack_l7", "cert_renewal_failed", "cert_expiring", "under_attack_on", "under_attack_off"];
const PRIORITIES = [["min", "Min"], ["low", "Low"], ["default", "Default"], ["high", "High"], ["urgent", "Urgent"]];
const NTFY_AUTH = [["none", "None"], ["token", "Access token"], ["basic", "Username and password"]];
const SMTP_TLS = [["starttls", "STARTTLS"], ["tls", "TLS"], ["none", "None (local relay only)"]];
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
    }),
  },
  email: {
    label: "Email",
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
    }),
  },
};

const secret = (isSet, placeholder) => ({
  type: "password",
  autocomplete: "off",
  placeholder: isSet ? "Saved. Leave empty to keep it." : placeholder,
});

function domainChoice(channel, domainNames, touch) {
  const summary = el("summary");
  const label = () => {
    const chosen = channel.domains ?? [];
    summary.textContent = chosen.length === 0 ? "Every domain" : chosen.join(", ");
  };
  label();
  const known = [...new Set([...domainNames, ...(channel.domains ?? [])])].sort();
  return field("Domains", el(
    "details.ua-limits",
    summary,
    el("p.hint", "Leave all off for every domain. Node events, such as a worker going down, always go out."),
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
    field("Webhook URL", input("", (value) => { hook.webhook_url = value; touch(); }, secret(hook.url_set, "https://discord.com/api/webhooks/…"))),
    field("Mentions", input((hook.mentions ?? []).join(" "), (value) => { hook.mentions = parseList(value); touch(); }, {
      class: "input mono",
      placeholder: "<@&ROLE_ID> <@USER_ID>",
    }), "Pinged when an attack starts or an alert fires. A role as <@&ID>, a user as <@ID>."),
  ];
}

function ntfyFields(ntfy, touch) {
  const auth = el("div.field-grid");
  const drawAuth = () => {
    auth.replaceChildren(
      ...(ntfy.auth === "token"
        ? [field("Access token", input("", (value) => { ntfy.access_token = value.trim(); touch(); }, { ...secret(ntfy.token_set, "tk_…"), class: "input mono" }))]
        : ntfy.auth === "basic"
          ? [
              field("Username", input(ntfy.username ?? "", (value) => { ntfy.username = value.trim() || null; touch(); }, { autocomplete: "off" })),
              field("Password", input("", (value) => { ntfy.password = value; touch(); }, secret(ntfy.password_set, "Password"))),
            ]
          : []),
    );
  };
  drawAuth();
  return [
    field("Server", input(ntfy.server_url, (value) => { ntfy.server_url = value; touch(); }, { class: "input mono", placeholder: "https://ntfy.sh" })),
    field("Topic", input(ntfy.topic, (value) => { ntfy.topic = value; touch(); }, { class: "input mono", required: true }), "Anyone who knows a topic on ntfy.sh can read it; pick a hard one to guess, or protect it."),
    field("Priority", select(ntfy.priority, PRIORITIES, (value) => { ntfy.priority = value; touch(); }), "For attacks starting and alerts. Other messages go out at most at Default."),
    field("Tags", input((ntfy.tags ?? []).join(", "), (value) => { ntfy.tags = value.split(",").map((tag) => tag.trim()).filter(Boolean); touch(); }, { placeholder: "shield, prod" })),
    field("Sign in", select(ntfy.auth, NTFY_AUTH, (value) => { ntfy.auth = value; drawAuth(); touch(); })),
    auth,
  ];
}

function emailFields(email, touch) {
  const port = numberInput(email.smtp_port, (value) => { email.smtp_port = value; touch(); }, { min: 1, max: 65535 });
  return [
    field("SMTP server", input(email.smtp_host, (value) => { email.smtp_host = value.trim(); touch(); }, { class: "input mono", placeholder: "smtp.example.com" })),
    field("Encryption", select(email.tls, SMTP_TLS, (value) => {
      if (Number(email.smtp_port) === SMTP_PORTS[email.tls]) {
        email.smtp_port = SMTP_PORTS[value];
        port.value = String(email.smtp_port);
      }
      email.tls = value;
      touch();
    }), "None sends in clear, so the panel takes it only for a relay on this host when it signs in."),
    field("Port", port),
    field("Username", input(email.username ?? "", (value) => { email.username = value.trim() || null; touch(); }, { autocomplete: "off", placeholder: "None" })),
    field("Password", input("", (value) => { email.password = value; touch(); }, secret(email.password_set, "Password"))),
    field("From", input(email.from, (value) => { email.from = value; touch(); }, { placeholder: "DitchDDoS <alerts@example.com>" })),
    field("To", input((email.to ?? []).join(", "), (value) => { email.to = parseList(value); touch(); }, { placeholder: "oncall@example.com, ops@example.com" })),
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
      field("Name", input(channel.name, (value) => { channel.name = value; touch(); }, { required: true })),
      ...spec.fields(channel, touch),
    ),
    domainChoice(channel, domainNames, touch),
    field("Events", events),
    el(
      "div.table-tools",
      saved
        ? button("Send test", async () => {
            const [delivery] = await api.testNotifications(kind, saved);
            if (delivery?.error) toast(`${saved}: ${delivery.error}`, "bad");
            else toast(`Sent a test to ${saved}`);
          }, { name: "bx-send" })
        : el("span.hint", "Save it to send a test."),
      el("div.table-tools-end", button("Remove", remove, { kind: "danger", name: "bx-trash" })),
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
        ? el("p.hint", "Every domain uses the thresholds above.")
        : table(
            [
              { title: "Domain", cell: (name) => el("strong", name) },
              {
                title: "Detect",
                cell: (name) => select(detection.overrides[name].mode ?? "", [["", "As above"], ...MODES], (value) => {
                  detection.overrides[name].mode = value || null;
                  touch();
                }, { "aria-label": `Mode for ${name}` }),
              },
              {
                title: "At least (req/s)",
                cell: (name) => input(detection.overrides[name].min_rps ?? "", (value) => {
                  detection.overrides[name].min_rps = value.trim() === "" ? null : Number(value);
                  touch();
                }, { type: "number", min: 0, placeholder: String(detection.min_rps), "aria-label": `Minimum rate for ${name}` }),
              },
              {
                title: "Times normal",
                cell: (name) => input(detection.overrides[name].baseline_multiplier ?? "", (value) => {
                  detection.overrides[name].baseline_multiplier = value.trim() === "" ? null : Number(value);
                  touch();
                }, { type: "number", min: 0, step: "0.1", placeholder: String(detection.baseline_multiplier), "aria-label": `Multiplier for ${name}` }),
              },
              {
                title: "",
                cell: (name) => button("", async () => {
                  delete detection.overrides[name];
                  drawOverrides();
                  touch();
                }, { name: "bx-x", title: `Remove the override of ${name}`, kind: "quiet" }),
              },
            ],
            names,
            { rowKey: (name) => name },
          ),
      unused.length > 0 &&
        select("", [["", "Override a domain"], ...unused.map((name) => [name, name])], (value) => {
          if (!value) return;
          detection.overrides[value] = {};
          drawOverrides();
          touch();
        }, { "aria-label": "Override a domain" }),
    );
  };
  drawOverrides();

  return section(
    "Attack detection",
    "Every node detects on its own; the panel merges what they report and posts one incident.",
    el(
      "div.field-grid",
      field("Detect", select(detection.mode, MODES, set("mode"))),
      field("At least (requests/s)", numberInput(detection.min_rps, set("min_rps"))),
      field("Times normal traffic", numberInput(detection.baseline_multiplier, set("baseline_multiplier"), { step: "0.1" })),
      field("Blocked share that counts (%)", numberInput(Math.round(detection.blocked_ratio * 100), set("blocked_ratio", 0.01)), "Of the requests the WAF blocked or challenged."),
      field("L3 drops that count (packets/s)", numberInput(detection.xdp_min_pps, set("xdp_min_pps"))),
      field("Starts after (seconds)", numberInput(detection.start_after_secs, set("start_after_secs"))),
      field("Ends after (seconds)", numberInput(detection.end_after_secs, set("end_after_secs"))),
      field("Update the message every (seconds)", numberInput(detection.update_every_secs, set("update_every_secs"))),
    ),
    el("h3.subhead", "Per-domain alert thresholds"),
    overrides,
  );
}

function top(list, label) {
  if (!list?.length) return null;
  return el("div", el("span.hint", `${label}: `), list.slice(0, 3).map((hitter) => `${hitter.key} (${compact(hitter.count)})`).join(", "));
}

function incidentsSection(incidents) {
  return section(
    "Recent incidents",
    "Kept by the panel since it started.",
    incidents.length === 0
      ? empty("No incidents")
      : table(
          [
            {
              title: "Started",
              cell: (incident) => el("div", dateTime(incident.started_at), el("div.hint", incident.ended_at ? `lasted ${duration(incident.ended_at - incident.started_at)}` : "")),
            },
            {
              title: "State",
              cell: (incident) => (incident.ended_at ? statusDot("idle", "Ended") : statusDot("bad", "Ongoing")),
            },
            {
              title: "What",
              cell: (incident) => el(
                "div",
                el("strong", incident.kind === "l3" ? "Packet flood" : incident.domain ?? "Attack"),
                el("div.hint", `${incident.layer}, on ${incident.nodes.join(", ")}`),
              ),
            },
            {
              title: "Peak",
              cell: (incident) => (incident.kind === "l3"
                ? `${compact(incident.peak.pps)} packets/s`
                : `${compact(incident.peak.rps)} req/s, ${compact(incident.peak.blocked_rps)} blocked`),
            },
            {
              title: "Summary",
              cell: (incident) => el(
                "div.incident-summary",
                incident.kind === "l3"
                  ? el("div", `${count(incident.totals.dropped_packets)} packets dropped`)
                  : el("div", `${count(incident.totals.requests)} requests, ${count(incident.totals.blocked)} blocked, ${count(incident.totals.bans)} bans`),
                top(incident.top.ips, "Addresses"),
                top(incident.top.countries, "Countries"),
                top(incident.top.asns, "Networks"),
                top(incident.top.rules, "Rules"),
                top(incident.top.presets, "Presets"),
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
    root.append(notice("bad", "Notifications could not be loaded", err.message));
    return null;
  }
  const body = el("div");
  const domainNames = domains.map(({ domain }) => domain.domain);
  let draft;

  const form = editor(async () => {
    const payload = { attack_detection: draft.attack_detection };
    for (const [kind, spec] of Object.entries(KINDS)) payload[spec.list] = draft[spec.list].map(spec.payload);
    data = await api.updateNotifications(payload);
    toast("Notifications saved");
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
            ? [el("p.hint", `No ${spec.label} channel for every domain.`)]
            : everywhere.map(card(kind))),
        );
      }
      clear(scoped).append(...(perDomain.length === 0 ? [el("p.hint", "No domain has a channel of its own.")] : perDomain));
    };
    drawChannels();

    const addButton = (kind, label) => button(label, async () => {
      draft[KINDS[kind].list].push(KINDS[kind].fresh([], EVENTS.map(([key]) => key)));
      drawChannels();
      form.touch();
    }, { name: "bx-plus" });

    clear(body).append(
      section(
        "Discord webhooks",
        "Every event from every domain: L7 and L3 attacks starting and ending, certificates, Under Attack mode, nodes and feeds. Attack messages are edited in place while they last.",
        global.discord,
        addButton("discord", "Add webhook"),
      ),
      section(
        "ntfy push",
        "Push notifications to phones and desktops through ntfy.sh or your own ntfy server. An attack sends its start and its summary.",
        global.ntfy,
        addButton("ntfy", "Add ntfy topic"),
      ),
      section(
        "Email",
        "Alerts by SMTP. An attack sends its start and its summary.",
        global.email,
        addButton("email", "Add email channel"),
      ),
      section(
        "Per-domain channels",
        "A channel of its own for one domain or a few, such as the team that runs it. Their attack thresholds are set below.",
        scoped,
        el(
          "div.table-tools",
          select("", [["", "Pick a domain"], ...domainNames.map((name) => [name, name])], (value) => { adding = value; }, { "aria-label": "Domain for the new channel" }),
          select(addingKind, Object.entries(KINDS).map(([kind, spec]) => [kind, spec.label]), (value) => { addingKind = value; }, { "aria-label": "Kind of the new channel" }),
          button("Add channel for this domain", async () => {
            if (!adding) {
              toast("Pick a domain first.", "bad");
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
  root.append(header("Notifications", "Where attacks and failures are reported, by Discord, ntfy or email, for every domain or for one."), body, form.bar);
  return () => form.clean();
}
