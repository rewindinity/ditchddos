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

const parseList = (text) => text.split(",").map((part) => part.trim()).filter(Boolean);

function domainChoice(hook, domainNames, touch) {
  const summary = el("summary");
  const label = () => {
    const chosen = hook.domains ?? [];
    summary.textContent = chosen.length === 0 ? "Every domain" : chosen.join(", ");
  };
  label();
  const known = [...new Set([...domainNames, ...(hook.domains ?? [])])].sort();
  return field("Domains", el(
    "details.ua-limits",
    summary,
    el("p.hint", "Leave all off for every domain. Node events, such as a worker going down, always go out."),
    el(
      "div.toggle-list",
      known.map((name) => toggle((hook.domains ?? []).includes(name), (on) => {
        const chosen = new Set(hook.domains ?? []);
        if (on) chosen.add(name);
        else chosen.delete(name);
        hook.domains = [...chosen].sort();
        label();
        touch();
      }, name)),
    ),
  ));
}

function webhookCard(hook, remove, touch, domainNames) {
  const events = el(
    "div.toggle-list",
    EVENTS.map(([key, label]) =>
      toggle(hook.events.includes(key), (on) => {
        hook.events = on ? [...hook.events, key] : hook.events.filter((event) => event !== key);
        touch();
      }, label),
    ),
  );
  return el(
    "div.webhook",
    el(
      "div.field-grid",
      field("Name", input(hook.name, (value) => { hook.name = value; touch(); }, { required: true })),
      field("Webhook URL", input("", (value) => { hook.webhook_url = value; touch(); }, {
        type: "password",
        autocomplete: "off",
        placeholder: hook.url_set ? "Saved. Leave empty to keep it." : "https://discord.com/api/webhooks/…",
      })),
      field("Mention role ID", input(hook.mention_role_id ?? "", (value) => { hook.mention_role_id = value.trim() || null; touch(); }, {
        class: "input mono",
        placeholder: "None",
      }), "Mentioned when an attack starts or an alert fires."),
    ),
    domainChoice(hook, domainNames, touch),
    field("Events", events),
    el(
      "div.table-tools",
      hook.url_set && hook.saved_name
        ? button("Send test", async () => {
            const [delivery] = await api.testNotifications(hook.saved_name);
            if (delivery?.error) toast(`${hook.saved_name}: ${delivery.error}`, "bad");
            else toast(`Sent a test to ${hook.saved_name}`);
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
    const saved = await api.updateNotifications({
      webhooks: draft.webhooks.map((hook) => ({
        name: hook.name.trim(),
        webhook_url: hook.webhook_url || undefined,
        previous_name: hook.saved_name ?? undefined,
        events: hook.events,
        domains: hook.domains ?? [],
        mention_role_id: hook.mention_role_id ?? undefined,
      })),
      attack_detection: draft.attack_detection,
    });
    data = saved;
    toast("Notifications saved");
    // The controls hold the previous object, so a later edit would never reach this one.
    draw();
  });

  function draw() {
    draft = structuredClone(data);
    for (const hook of draft.webhooks) hook.saved_name = hook.name;
    const everywhere = el("div.webhooks");
    const scoped = el("div.webhooks");
    let adding = "";
    const drawHooks = () => {
      const card = (hook) => webhookCard(hook, async () => {
        draft.webhooks = draft.webhooks.filter((other) => other !== hook);
        drawHooks();
        form.touch();
      }, form.touch, domainNames);
      const global = draft.webhooks.filter((hook) => !(hook.domains ?? []).length);
      const perDomain = draft.webhooks.filter((hook) => (hook.domains ?? []).length);
      clear(everywhere).append(
        ...(global.length === 0
          ? [empty("No webhook for everything", "Add a Discord webhook to hear about attacks, expiring certificates and failures.")]
          : global.map(card)),
      );
      clear(scoped).append(
        ...(perDomain.length === 0
          ? [el("p.hint", "No domain has a webhook of its own.")]
          : perDomain.map(card)),
      );
    };
    drawHooks();
    clear(body).append(
      section(
        "Discord webhooks",
        "Every event from every domain: L7 and L3 attacks starting and ending, certificates, Under Attack mode, nodes and feeds. Kept on this node, so a cluster push never carries a webhook URL.",
        everywhere,
        button("Add webhook", async () => {
          draft.webhooks.push({ name: "", events: EVENTS.map(([key]) => key), domains: [], mention_role_id: null, url_set: false });
          drawHooks();
          form.touch();
        }, { name: "bx-plus" }),
      ),
      section(
        "Per-domain webhooks",
        "A channel of its own for one domain or a few, such as the team that runs it. Their attack thresholds are set below.",
        scoped,
        el(
          "div.table-tools",
          select("", [["", "Pick a domain"], ...domainNames.map((name) => [name, name])], (value) => { adding = value; }, { "aria-label": "Domain for the new webhook" }),
          button("Add webhook for this domain", async () => {
            if (!adding) {
              toast("Pick a domain first.", "bad");
              return;
            }
            draft.webhooks.push({ name: adding, events: ["attack_l7", "cert_renewal_failed", "cert_expiring", "under_attack_on", "under_attack_off"], domains: [adding], mention_role_id: null, url_set: false });
            drawHooks();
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
  root.append(header("Notifications", "Where attacks and failures are reported, for every domain or for one."), body, form.bar);
  return () => form.clean();
}
