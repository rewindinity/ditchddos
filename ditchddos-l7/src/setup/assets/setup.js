import { clear, el, svg } from "./dom.js";
import { field, input, linesInput, notice, numberInput, segmented, toggle } from "./ui.js";

const app = document.getElementById("app");

class SetupError extends Error {}

async function call(method, path, body) {
  const options = { method, headers: { "X-Ditch-Setup": "1" } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetch(`/api/setup/${path}`, options);
  } catch {
    throw new SetupError("The node did not answer. Check that it is still running.");
  }
  const payload = await response.json().catch(() => null);
  if (!response.ok) throw new SetupError(payload?.error ?? `The node answered ${response.status}.`);
  return payload;
}

let state = null;
let answers = null;
let current = 0;
let repeatPassword = "";

const runsPanel = () => answers.role !== "waf-only";
const runsWaf = () => answers.role !== "panel-only";
const isIp = (host) => /^[0-9.]+$/.test(host) || host.includes(":");

const STEPS = [
  { title: "Role", show: () => true, draw: drawRole },
  { title: "Panel address", show: runsPanel, draw: drawPanelAddress, check: checkPanelAddress },
  { title: "Panel TLS", show: runsPanel, draw: drawPanelTls },
  { title: "Admin account", show: runsPanel, draw: drawAdmin, check: checkAdmin },
  { title: "Certificate renewal", show: () => true, draw: drawRenewal },
  { title: "Statistics", show: () => true, draw: drawStatistics },
  { title: "Cluster", show: () => true, draw: drawCluster },
  { title: "Notifications", show: runsPanel, draw: drawNotifications },
  { title: "First protected domain", show: runsPanel, draw: drawDomain },
  { title: "Summary", show: () => true, draw: drawSummary },
];

function visibleSteps() {
  return STEPS.filter((step) => step.show());
}

function result(kind, title, body) {
  return notice(kind, title, body);
}

function drawRole() {
  const detected = state.detected;
  const xdpBox = el("div.setup-card");
  const drawXdp = () => {
    clear(xdpBox);
    if (!runsWaf()) return;
    const attached = detected.xdp_interfaces.length
      ? `attached to ${detected.xdp_interfaces.join(", ")}`
      : "attached to no interface";
    xdpBox.append(
      toggle(answers.xdp, (value) => { answers.xdp = value; }, "Filter at L3/L4 with XDP",
        "Off runs as --no-xdp, with L7 rejecting bans itself."),
      detected.xdp_maps_pinned
        ? result("info", "XDP maps are pinned", `The filter is ${attached}.`)
        : result("warn", "No pinned XDP maps were found",
          detected.attach_command
            ? `Attach the filter to the uplink as root before XDP can work: ${detected.attach_command}`
            : "Attach the filter with ditchddos-xdp before XDP can work."),
    );
  };
  drawXdp();
  return [
    field("What does this node run", segmented(answers.role, [
      ["all", "WAF and panel"],
      ["waf-only", "WAF only"],
      ["panel-only", "Panel only"],
    ], (value) => {
      answers.role = value;
      drawXdp();
      drawSteps();
    }, "Role")),
    state.mode_flag && result("info", "A role flag is on the command line",
      "It wins over this choice until it is removed from the unit."),
    xdpBox,
  ];
}

let hostWarning = null;

function drawPanelAddress() {
  hostWarning = el("div");
  return [
    field("Domain name or IP address", input(answers.panel.host, (value) => {
      answers.panel.host = value.trim();
    }, { placeholder: state.detected.hostname ?? "panel.example.com", spellcheck: "false" }),
    "The name browsers use to reach the panel. An IP address takes a self-signed certificate."),
    field("Bind address", input(answers.panel.bind, (value) => { answers.panel.bind = value.trim(); }, {
      spellcheck: "false",
    }), "Ports 80 and 443 stay with the WAF."),
    hostWarning,
  ];
}

async function checkPanelAddress() {
  const host = answers.panel.host;
  if (!host || isIp(host)) {
    answers.panel.tls = answers.panel.tls === "custom" ? "custom" : "self_signed";
    return true;
  }
  const check = await call("POST", "check-host", { host });
  if (check.points_here || hostWarning.dataset.shown === host) return true;
  hostWarning.dataset.shown = host;
  clear(hostWarning).append(result("warn", `${host} does not point to this host`,
    check.resolved.length
      ? `It resolves to ${check.resolved.join(", ")}. Press Next again to keep it.`
      : "It does not resolve. Press Next again to keep it."));
  return false;
}

function drawPanelTls() {
  const host = answers.panel.host;
  const acme = el("div.setup-card");
  const drawAcme = () => {
    clear(acme);
    if (answers.panel.tls !== "acme") return;
    acme.append(
      field("Contact email for Let's Encrypt", input(answers.panel.acme_email ?? "", (value) => {
        answers.panel.acme_email = value.trim() || null;
      }, { type: "email" }), "Optional; Let's Encrypt writes before a certificate expires."),
      toggle(answers.panel.acme_staging, (value) => { answers.panel.acme_staging = value; },
        "Use the staging CA", "For trials: its certificates are not trusted by browsers."),
    );
  };
  if (!host || isIp(host)) {
    answers.panel.tls = answers.panel.tls === "custom" ? "custom" : "self_signed";
    return [result("info", "Self-signed certificate",
      "A panel reached by IP address cannot get a Let's Encrypt certificate. Compare the fingerprint the console shows with the browser's.")];
  }
  const options = [["acme", "Let's Encrypt"], ["self_signed", "Self-signed"]];
  if (answers.panel.tls === "custom") options.push(["custom", "Keep the custom files"]);
  drawAcme();
  return [
    field("Panel certificate", segmented(answers.panel.tls, options, (value) => {
      answers.panel.tls = value;
      drawAcme();
    }, "Panel certificate")),
    acme,
  ];
}

function drawAdmin() {
  const admin = answers.admin;
  const totpBox = el("div.setup-card");
  const drawTotp = async (on) => {
    clear(totpBox);
    admin.totp_secret = null;
    admin.totp_code = null;
    if (!on) return;
    const setup = await call("POST", "totp");
    admin.totp_secret = setup.secret;
    totpBox.append(
      svg("svg", {
        class: "totp-qr",
        viewBox: `0 0 ${setup.qr_size} ${setup.qr_size}`,
        role: "img",
        "aria-label": "QR code for the authenticator app",
      }, svg("rect", { width: setup.qr_size, height: setup.qr_size, fill: "#fff" }),
      svg("path", { d: setup.qr_path, fill: "#000" })),
      el("p.totp-secret", el("code", setup.secret.match(/.{1,4}/g).join(" "))),
      field("Code from the app", input("", (value) => { admin.totp_code = value.trim(); }, {
        inputmode: "numeric",
        autocomplete: "one-time-code",
      })),
    );
  };
  return [
    field("Username", input(admin.username, (value) => { admin.username = value.trim(); }, {
      autocomplete: "username",
      spellcheck: "false",
    })),
    field("Password", input("", (value) => { admin.password = value || null; }, {
      type: "password",
      autocomplete: "new-password",
    }), admin.password_set
      ? "Leave empty to keep the current password."
      : "Leave empty to generate one, shown once at the end. At least 12 characters."),
    field("Repeat the password", input("", (value) => { repeatPassword = value; }, {
      type: "password",
      autocomplete: "new-password",
    })),
    admin.totp_enabled
      ? result("info", "Two-factor sign-in stays on", "ditchddos admin disable-totp turns it off.")
      : toggle(false, (on) => { drawTotp(on).catch(showError); },
        "Two-factor sign-in", "Every sign-in also asks for a code from an authenticator app."),
    totpBox,
  ];
}

function checkAdmin() {
  const password = answers.admin.password;
  if (password && password.length < 12) throw new SetupError("Use at least 12 characters.");
  if ((password ?? "") !== repeatPassword) throw new SetupError("The passwords differ.");
  if (answers.admin.totp_secret && !/^[0-9]{6}$/.test(answers.admin.totp_code ?? "")) {
    throw new SetupError("Enter the six digits the authenticator shows.");
  }
  return true;
}

function drawRenewal() {
  return [
    toggle(answers.renewal.auto_renew, (value) => { answers.renewal.auto_renew = value; },
      "Renew certificates automatically",
      "Off, a certificate is issued once and renewed only on request."),
    field("Days before expiry", numberInput(answers.renewal.renew_before_days, (value) => {
      answers.renewal.renew_before_days = value;
    }, { min: 1, max: 365 })),
  ];
}

function drawStatistics() {
  const statistics = answers.statistics;
  const details = el("div.setup-card");
  const outcome = el("div");
  const drawDetails = () => {
    clear(details);
    if (statistics.mode === "off") return;
    details.append(
      field("PostgreSQL URL", input("", (value) => { statistics.postgres_url = value.trim() || null; }, {
        type: "password",
        autocomplete: "off",
        placeholder: "postgres://ditch:password@db.example.com/ditch",
      }), statistics.postgres_configured ? "Leave empty to keep the current URL." : null),
      el("div", el("button.button.button-plain", {
        type: "button",
        onclick: async () => {
          clear(outcome).append(result("info", "Connecting…"));
          try {
            const check = await call("POST", "test-postgres", { url: statistics.postgres_url ?? "" });
            clear(outcome).append(result("info", `Connected to PostgreSQL ${check.server_version}`,
              check.tls ? "The connection uses TLS." : "The connection does not use TLS."));
          } catch (err) {
            clear(outcome).append(result("bad", "No connection", err.message));
          }
        },
      }, "Test the connection")),
      outcome,
      field("Keep traffic totals (hours, 0 keeps them)", numberInput(statistics.overall_retention_hours,
        (value) => { statistics.overall_retention_hours = value; })),
      statistics.mode === "full" && field("Keep request logs (hours, 0 keeps them)",
        numberInput(statistics.full_retention_hours, (value) => { statistics.full_retention_hours = value; })),
    );
  };
  drawDetails();
  return [
    field("Record statistics", segmented(statistics.mode, [
      ["off", "Off"], ["overall", "Totals"], ["full", "Totals and request logs"],
    ], (value) => {
      statistics.mode = value;
      drawDetails();
    }, "Statistics")),
    details,
  ];
}

function drawCluster() {
  const cluster = answers.cluster;
  if (!runsPanel()) {
    return [
      field("Cluster API bind address", input(cluster.api_bind, (value) => { cluster.api_bind = value.trim(); })),
      field("API key from the panel", input("", (value) => { cluster.api_key = value.trim() || null; }, {
        type: "password",
        autocomplete: "off",
      }), cluster.api_key_set ? "Leave empty to keep the current key." : "Without it the panel cannot manage this node."),
    ];
  }
  return [
    field("Worker cluster API URLs", linesInput(cluster.worker_nodes, (value) => { cluster.worker_nodes = value; }, {
      placeholder: "https://10.0.0.2:9443",
    }), "One per line. A key is generated for them and shown once at the end."),
    toggle(cluster.generate_ca, (value) => { cluster.generate_ca = value; },
      "Generate a cluster CA for mTLS", "Writes a CA, this panel's client certificate, and one server certificate per worker."),
  ];
}

function drawNotifications() {
  const notifications = answers.notifications;
  const outcome = el("div");
  return [
    field("Discord webhook URL", input("", (value) => { notifications.webhook_url = value.trim() || null; }, {
      type: "password",
      autocomplete: "off",
      placeholder: "https://discord.com/api/webhooks/…",
    }), notifications.webhook_set ? "Leave empty to keep the current webhook." : "Optional; attacks and alerts are posted there."),
    el("div", el("button.button.button-plain", {
      type: "button",
      onclick: async () => {
        clear(outcome).append(result("info", "Sending…"));
        try {
          await call("POST", "test-discord", { webhook_url: notifications.webhook_url ?? "" });
          clear(outcome).append(result("info", "Sent", "Check the channel for the test message."));
        } catch (err) {
          clear(outcome).append(result("bad", "Not sent", err.message));
        }
      },
    }, "Send a test message")),
    outcome,
  ];
}

const MONITOR_LISTS = [
  ["hetrixtools", "HetrixTools"],
  ["uptimerobot", "UptimeRobot"],
  ["betterstack", "Better Stack"],
];

function drawDomain() {
  const domain = answers.domain ?? {
    domain: "", backend_url: "", static_root: null, certificate: "acme", uptime_monitor: false, monitor_feeds: [],
  };
  domain.monitor_feeds ??= [];
  const commit = () => {
    answers.domain = domain.domain ? { ...domain, backend_url: domain.backend_url || null } : null;
  };
  const lists = el("div.setup-card");
  const drawLists = () => {
    clear(lists);
    if (!domain.uptime_monitor) return;
    lists.append(el("p.hint", "Monitors are recognized by address. These lists keep the addresses current:"));
    for (const [name, label] of MONITOR_LISTS) {
      lists.append(toggle(domain.monitor_feeds.includes(name), (on) => {
        domain.monitor_feeds = on
          ? [...domain.monitor_feeds.filter((other) => other !== name), name]
          : domain.monitor_feeds.filter((other) => other !== name);
        commit();
      }, `Fetch the ${label} list`, "Refreshed every 12 hours; a list that shrinks by half waits for review."));
    }
  };
  drawLists();
  return [
    field("Domain name", input(domain.domain, (value) => { domain.domain = value.trim(); commit(); }, {
      placeholder: "shop.example.com",
      spellcheck: "false",
    }), "Optional; more can be added in the panel."),
    field("Backend URL or files directory", input(domain.backend_url ?? domain.static_root ?? "", (value) => {
      const target = value.trim();
      domain.backend_url = target.startsWith("/") ? null : target;
      domain.static_root = target.startsWith("/") ? target : null;
      commit();
    }, { placeholder: "http://127.0.0.1:8080" })),
    field("Certificate", segmented(domain.certificate, [["acme", "Let's Encrypt"]], () => {}, "Certificate"),
      "Custom certificates can be uploaded in the panel."),
    toggle(domain.uptime_monitor, (value) => {
      domain.uptime_monitor = value;
      commit();
      drawLists();
    }, "Answer uptime monitors directly", "Their checks get a short answer and never reach the backend."),
    lists,
  ];
}

function summaryRows() {
  const rows = [["Role", { all: "WAF and panel", "waf-only": "WAF only", "panel-only": "Panel only" }[answers.role]]];
  if (runsWaf()) rows.push(["XDP", answers.xdp ? "on" : "off"]);
  if (runsPanel()) {
    rows.push(["Panel", `${answers.panel.host || "(no name)"} on ${answers.panel.bind}`]);
    rows.push(["Panel TLS", { acme: "Let's Encrypt", self_signed: "self-signed", custom: "custom files" }[answers.panel.tls]]);
    rows.push(["Admin", answers.admin.username + (answers.admin.totp_secret ? ", two-factor" : "")]);
  }
  rows.push(["Renewal", `${answers.renewal.auto_renew ? "automatic" : "on request"}, ${answers.renewal.renew_before_days} days before expiry`]);
  rows.push(["Statistics", answers.statistics.mode]);
  if (runsPanel()) rows.push(["Workers", String(answers.cluster.worker_nodes.length)]);
  if (answers.domain) rows.push(["First domain", answers.domain.domain]);
  if (answers.domain?.uptime_monitor) {
    const lists = answers.domain.monitor_feeds ?? [];
    rows.push(["Uptime monitors", lists.length ? `answered directly; lists from ${lists.join(", ")}` : "answered directly"]);
  }
  return rows;
}

function drawSummary() {
  return [
    el("dl.setup-facts", summaryRows().flatMap(([key, value]) => [el("dt", key), el("dd", value)])),
    result("info", "Nothing is written until you confirm",
      "The node then writes config.json and starts with it, without a restart."),
  ];
}

let errorBox = null;
let stepsList = null;

function showError(err) {
  if (!errorBox) return;
  clear(errorBox).append(result("bad", "Not yet", err.message));
}

function drawSteps() {
  if (!stepsList) return;
  const steps = visibleSteps();
  clear(stepsList).append(...steps.map((step, index) =>
    el("li", { "aria-current": index === current ? "step" : undefined }, step.title)));
}

async function apply(button) {
  button.disabled = true;
  try {
    const done = await call("POST", "apply", answers);
    drawDone(done);
  } catch (err) {
    showError(err);
    button.disabled = false;
  }
}

function render() {
  const steps = visibleSteps();
  current = Math.min(current, steps.length - 1);
  const step = steps[current];
  stepsList = el("ol.setup-steps", { "aria-label": "Setup steps" });
  errorBox = el("div", { role: "alert" });
  const last = current === steps.length - 1;
  const next = el("button.button.button-primary", {
    type: "button",
    onclick: async () => {
      clear(errorBox);
      if (last) return apply(next);
      try {
        if (step.check && !(await step.check())) return;
        current += 1;
        render();
      } catch (err) {
        showError(err);
      }
    },
  }, last ? "Write and start" : "Next");
  clear(app).append(el("main.setup",
    el("nav", stepsList),
    el("section.setup-card",
      el("h1", step.title),
      step.draw(),
      errorBox,
      el("div.setup-nav",
        el("button.button.button-plain", {
          type: "button",
          disabled: current === 0,
          onclick: () => { current -= 1; render(); },
        }, "Back"),
        next),
    )));
  drawSteps();
}

function drawDone(done) {
  const shown = done.shown_once.map((item) => {
    const parts = item.value.split(" ");
    return el("div.field", el("strong", item.label), parts.length > 1
      ? el("ol.recovery-codes", parts.map((part) => el("li", el("code", part))))
      : el("p.setup-secret", item.value));
  });
  clear(app).append(el("main.setup",
    el("nav"),
    el("section.setup-card",
      el("h1", "Setup is finished"),
      shown.length > 0 && result("warn", "Copy these now", "They are not shown again."),
      shown,
      done.notes.map((note) => el("p", note)),
      done.panel_url
        ? el("p", "The panel starts in a few seconds at ", el("a", { href: done.panel_url }, done.panel_url), ".")
        : el("p", "The node starts in a few seconds. This page no longer works."),
    )));
}

async function start() {
  const params = new URLSearchParams(location.search);
  const token = params.get("token");
  if (token) {
    history.replaceState(null, "", "/");
    try {
      await call("POST", "session", { token });
    } catch (err) {
      clear(app).append(el("main.login", el("p.form-error", err.message)));
      return;
    }
  }
  try {
    state = await call("GET", "state");
  } catch (err) {
    clear(app).append(el("main.login", el("p.form-error", err.message)));
    return;
  }
  answers = state.answers;
  render();
}

start();
