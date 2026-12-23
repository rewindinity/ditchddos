import { clear, el, svg } from "./dom.js";
import { LANGUAGES, language, rememberLanguage, t, tn } from "./i18n.js";
import { advanced, field, input, linesInput, notice, numberInput, segmented, select, toggle } from "./ui.js";

const app = document.getElementById("app");

class SetupError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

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
    throw new SetupError(t("The node did not answer. Check that it is still running."));
  }
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    throw new SetupError(payload?.error ?? t("The node answered {status}.", { status: response.status }), response.status);
  }
  return payload;
}

let state = null;
let answers = null;
let current = 0;
let repeatPassword = "";

let quick = true;

const runsPanel = () => answers.role !== "waf-only";
const runsWaf = () => answers.role !== "panel-only";
const isIp = (host) => /^[0-9.]+$/.test(host) || host.includes(":");

// Quick setup asks only what has no good default; the full one asks for everything.
const full = (show) => () => !quick && show();
const always = () => true;

const STEPS = [
  { title: t("Kind of setup"), show: always, draw: drawKind },
  { title: t("Role"), show: full(always), draw: drawRole },
  { title: t("Panel address"), show: runsPanel, draw: drawPanelAddress, check: checkPanelAddress },
  { title: t("Panel TLS"), show: full(runsPanel), draw: drawPanelTls },
  { title: t("Admin account"), show: runsPanel, draw: drawAdmin, check: checkAdmin },
  { title: t("Certificate renewal"), show: full(always), draw: drawRenewal },
  { title: t("Statistics"), show: full(always), draw: drawStatistics },
  { title: t("Cluster"), show: full(always), draw: drawCluster },
  { title: t("Notifications"), show: full(runsPanel), draw: drawNotifications },
  { title: t("First protected domain"), show: runsPanel, draw: drawDomain },
  { title: t("Summary"), show: always, draw: drawSummary },
];

function visibleSteps() {
  return STEPS.filter((step) => step.show());
}

function result(kind, title, body) {
  return notice(kind, title, body);
}

function drawKind() {
  const hint = el("p.hint");
  const drawHint = () => {
    hint.textContent = quick
      ? t("Four short steps: the panel's address, your account, a first domain and a summary. Everything else gets sensible defaults, and you can change it in the panel later.")
      : t("Asks about everything: the node's role, certificates, statistics, a cluster and notifications.");
  };
  drawHint();
  return [
    field(t("How do you want to set it up?"), segmented(quick ? "quick" : "full", [
      ["quick", t("Quick (recommended)")],
      ["full", t("Every setting")],
    ], (value) => {
      quick = value === "quick";
      drawHint();
      drawSteps();
    }, t("Kind of setup"))),
    hint,
  ];
}

function drawRole() {
  const detected = state.detected;
  const xdpBox = el("div.setup-card");
  const drawXdp = () => {
    clear(xdpBox);
    if (!runsWaf()) return;
    const attached = detected.xdp_interfaces.length
      ? t("attached to {interfaces}", { interfaces: detected.xdp_interfaces.join(", ") })
      : t("attached to no interface");
    xdpBox.append(
      toggle(answers.xdp, (value) => { answers.xdp = value; }, t("Filter at L3/L4 with XDP"),
        t("Off runs as --no-xdp, with L7 rejecting bans itself.")),
      detected.xdp_maps_pinned
        ? result("info", t("XDP maps are pinned"), t("The filter is {attached}.", { attached }))
        : result("warn", t("No pinned XDP maps were found"),
          detected.attach_command
            ? t("Attach the filter to the uplink as root before XDP can work: {attach_command}", { attach_command: detected.attach_command })
            : t("Attach the filter with ditchddos-xdp before XDP can work.")),
    );
  };
  drawXdp();
  return [
    field(t("What does this node run"), segmented(answers.role, [
      ["all", t("WAF and panel")],
      ["waf-only", t("WAF only")],
      ["panel-only", t("Panel only")],
    ], (value) => {
      answers.role = value;
      drawXdp();
      drawSteps();
    }, t("Role"))),
    state.mode_flag && result("info", t("A role flag is on the command line"),
      t("It wins over this choice until it is removed from the unit.")),
    xdpBox,
  ];
}

let hostWarning = null;

function drawPanelAddress() {
  hostWarning = el("div");
  return [
    field(t("Domain name or IP address"), input(answers.panel.host, (value) => {
      answers.panel.host = value.trim();
    }, { placeholder: state.detected.hostname ?? "panel.example.com", spellcheck: "false" }),
    t("The name browsers use to reach the panel. An IP address takes a self-signed certificate.")),
    advanced(t("Listening address and who may connect"), field(t("Bind address"), input(answers.panel.bind, (value) => { answers.panel.bind = value.trim(); }, {
      spellcheck: "false",
    }), t("Ports 80 and 443 stay with the WAF.")),
    field(t("Who may open the panel"), linesInput(answers.panel.allowed_networks, (value) => { answers.panel.allowed_networks = value; }, {
      rows: 3,
      spellcheck: "false",
    }), t("Addresses or CIDRs, one per line; filled in with the network this browser connects from. Empty lets anyone. Loopback always may, so an SSH tunnel still works."))),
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
  clear(hostWarning).append(result("warn", t("{host} does not point to this host", { host }),
    check.resolved.length
      ? t("It resolves to {addresses}. Press Next again to keep it.", { addresses: check.resolved.join(", ") })
      : t("It does not resolve. Press Next again to keep it.")));
  return false;
}

function drawPanelTls() {
  const host = answers.panel.host;
  const acme = el("div.setup-card");
  const drawAcme = () => {
    clear(acme);
    if (answers.panel.tls !== "acme") return;
    acme.append(
      field(t("Contact email for Let's Encrypt"), input(answers.panel.acme_email ?? "", (value) => {
        answers.panel.acme_email = value.trim() || null;
      }, { type: "email" }), t("Optional; Let's Encrypt writes before a certificate expires.")),
      toggle(answers.panel.acme_staging, (value) => { answers.panel.acme_staging = value; },
        t("Use the staging CA"), t("For trials: its certificates are not trusted by browsers.")),
    );
  };
  if (!host || isIp(host)) {
    answers.panel.tls = answers.panel.tls === "custom" ? "custom" : "self_signed";
    return [result("info", t("Self-signed certificate"),
      t("A panel reached by IP address cannot get a Let's Encrypt certificate. Compare the fingerprint the console shows with the browser's."))];
  }
  const options = [["acme", t("Let's Encrypt")], ["self_signed", t("Self-signed")]];
  if (answers.panel.tls === "custom") options.push(["custom", t("Keep the custom files")]);
  drawAcme();
  return [
    field(t("Panel certificate"), segmented(answers.panel.tls, options, (value) => {
      answers.panel.tls = value;
      drawAcme();
    }, t("Panel certificate"))),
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
        "aria-label": t("QR code for the authenticator app"),
      }, svg("rect", { width: setup.qr_size, height: setup.qr_size, fill: "#fff" }),
      svg("path", { d: setup.qr_path, fill: "#000" })),
      el("p.totp-secret", el("code", setup.secret.match(/.{1,4}/g).join(" "))),
      field(t("Code from the app"), input("", (value) => { admin.totp_code = value.trim(); }, {
        inputmode: "numeric",
        autocomplete: "one-time-code",
      })),
    );
  };
  return [
    field(t("Username"), input(admin.username, (value) => { admin.username = value.trim(); }, {
      autocomplete: "username",
      spellcheck: "false",
    })),
    field(t("Password"), input("", (value) => { admin.password = value || null; }, {
      type: "password",
      autocomplete: "new-password",
    }), admin.password_set
      ? t("Leave empty to keep the current password.")
      : t("Leave empty to generate one, shown once at the end. At least 12 characters.")),
    field(t("Repeat the password"), input("", (value) => { repeatPassword = value; }, {
      type: "password",
      autocomplete: "new-password",
    })),
    admin.totp_enabled
      ? result("info", t("Two-factor sign-in stays on"), t("ditchddos admin disable-totp turns it off."))
      : toggle(false, (on) => { drawTotp(on).catch(showError); },
        t("Two-factor sign-in"), t("Every sign-in also asks for a code from an authenticator app.")),
    totpBox,
  ];
}

function checkAdmin() {
  const password = answers.admin.password;
  if (password && password.length < 12) throw new SetupError(t("Use at least 12 characters."));
  if ((password ?? "") !== repeatPassword) throw new SetupError(t("The passwords differ."));
  if (answers.admin.totp_secret && !/^[0-9]{6}$/.test(answers.admin.totp_code ?? "")) {
    throw new SetupError(t("Enter the six digits the authenticator shows."));
  }
  return true;
}

function drawRenewal() {
  return [
    toggle(answers.renewal.auto_renew, (value) => { answers.renewal.auto_renew = value; },
      t("Renew certificates automatically"),
      t("Off, a certificate is issued once and renewed only on request.")),
    field(t("Days before expiry"), numberInput(answers.renewal.renew_before_days, (value) => {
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
      field(t("PostgreSQL URL"), input("", (value) => { statistics.postgres_url = value.trim() || null; }, {
        type: "password",
        autocomplete: "off",
        placeholder: "postgres://ditch:password@db.example.com/ditch",
      }), statistics.postgres_configured ? t("Leave empty to keep the current URL.") : null),
      el("div", el("button.button.button-plain", {
        type: "button",
        onclick: async () => {
          clear(outcome).append(result("info", t("Connecting…")));
          try {
            const check = await call("POST", "test-postgres", { url: statistics.postgres_url ?? "" });
            clear(outcome).append(result("info", t("Connected to PostgreSQL {server_version}", { server_version: check.server_version }),
              check.tls ? t("The connection uses TLS.") : t("The connection does not use TLS.")));
          } catch (err) {
            clear(outcome).append(result("bad", t("No connection"), err.message));
          }
        },
      }, t("Test the connection"))),
      outcome,
      field(t("Keep traffic totals (hours, 0 keeps them)"), numberInput(statistics.overall_retention_hours,
        (value) => { statistics.overall_retention_hours = value; })),
      statistics.mode === "full" && field(t("Keep request logs (hours, 0 keeps them)"),
        numberInput(statistics.full_retention_hours, (value) => { statistics.full_retention_hours = value; })),
    );
  };
  drawDetails();
  return [
    field(t("Record statistics"), segmented(statistics.mode, [
      ["off", t("Off")], ["overall", t("Totals")], ["full", t("Totals and request logs")],
    ], (value) => {
      statistics.mode = value;
      drawDetails();
    }, t("Statistics"))),
    details,
  ];
}

function drawCluster() {
  const cluster = answers.cluster;
  if (!runsPanel()) {
    return [
      field(t("Cluster API bind address"), input(cluster.api_bind, (value) => { cluster.api_bind = value.trim(); })),
      field(t("API key from the panel"), input("", (value) => { cluster.api_key = value.trim() || null; }, {
        type: "password",
        autocomplete: "off",
      }), cluster.api_key_set ? t("Leave empty to keep the current key.") : t("Without it the panel cannot manage this node.")),
    ];
  }
  return [
    field(t("Worker cluster API URLs"), linesInput(cluster.worker_nodes, (value) => { cluster.worker_nodes = value; }, {
      placeholder: "https://10.0.0.2:9443",
    }), t("One per line. A key is generated for them and shown once at the end.")),
    toggle(cluster.generate_ca, (value) => { cluster.generate_ca = value; },
      t("Generate a cluster CA for mTLS"), t("Writes a CA, this panel's client certificate, and one server certificate per worker.")),
  ];
}

function drawNotifications() {
  const notifications = answers.notifications;
  const outcome = el("div");
  return [
    field(t("Discord webhook URL"), input("", (value) => { notifications.webhook_url = value.trim() || null; }, {
      type: "password",
      autocomplete: "off",
      placeholder: "https://discord.com/api/webhooks/…",
    }), notifications.webhook_set ? t("Leave empty to keep the current webhook.") : t("Optional; attacks and alerts are posted there.")),
    el("div", el("button.button.button-plain", {
      type: "button",
      onclick: async () => {
        clear(outcome).append(result("info", t("Sending…")));
        try {
          await call("POST", "test-discord", { webhook_url: notifications.webhook_url ?? "" });
          clear(outcome).append(result("info", t("Sent"), t("Check the channel for the test message.")));
        } catch (err) {
          clear(outcome).append(result("bad", t("Not sent"), err.message));
        }
      },
    }, t("Send a test message"))),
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
    lists.append(el("p.hint", t("Monitors are recognized by address. These lists keep the addresses current:")));
    for (const [name, label] of MONITOR_LISTS) {
      lists.append(toggle(domain.monitor_feeds.includes(name), (on) => {
        domain.monitor_feeds = on
          ? [...domain.monitor_feeds.filter((other) => other !== name), name]
          : domain.monitor_feeds.filter((other) => other !== name);
        commit();
      }, t("Fetch the {label} list", { label }), t("Refreshed every 12 hours; a list that shrinks by half waits for review.")));
    }
  };
  drawLists();
  return [
    field(t("Domain name"), input(domain.domain, (value) => { domain.domain = value.trim(); commit(); }, {
      placeholder: "shop.example.com",
      spellcheck: "false",
    }), t("Optional; more can be added in the panel.")),
    field(t("Backend URL or files directory"), input(domain.backend_url ?? domain.static_root ?? "", (value) => {
      const target = value.trim();
      domain.backend_url = target.startsWith("/") ? null : target;
      domain.static_root = target.startsWith("/") ? target : null;
      commit();
    }, { placeholder: "http://127.0.0.1:8080" })),
    field(t("Certificate"), segmented(domain.certificate, [["acme", t("Let's Encrypt")]], () => {}, t("Certificate")),
      t("Custom certificates can be uploaded in the panel.")),
    toggle(domain.uptime_monitor, (value) => {
      domain.uptime_monitor = value;
      commit();
      drawLists();
    }, t("Answer uptime monitors directly"), t("Their checks get a short answer and never reach the backend.")),
    lists,
  ];
}

function summaryRows() {
  const rows = [[t("Role"), { all: t("WAF and panel"), "waf-only": t("WAF only"), "panel-only": t("Panel only") }[answers.role]]];
  if (runsWaf()) rows.push(["XDP", answers.xdp ? t("on") : t("off")]);
  if (runsPanel()) {
    rows.push([t("Panel"), t("{host} on {bind}", { host: answers.panel.host || t("(no name)"), bind: answers.panel.bind })]);
    rows.push([t("Panel TLS"), { acme: t("Let's Encrypt"), self_signed: t("self-signed"), custom: t("custom files") }[answers.panel.tls]]);
    rows.push([t("Admin"), answers.admin.username + (answers.admin.totp_secret ? t(", two-factor") : "")]);
  }
  rows.push([t("Renewal"), tn(answers.renewal.renew_before_days, "{mode}, {n} day before expiry", "{mode}, {n} days before expiry", { mode: answers.renewal.auto_renew ? t("automatic") : t("on request") })]);
  rows.push([t("Statistics"), answers.statistics.mode]);
  if (runsPanel()) rows.push([t("Workers"), String(answers.cluster.worker_nodes.length)]);
  if (answers.domain) rows.push([t("First domain"), answers.domain.domain]);
  if (answers.domain?.uptime_monitor) {
    const lists = answers.domain.monitor_feeds ?? [];
    rows.push([t("Uptime monitors"), lists.length ? t("answered directly; lists from {lists}", { lists: lists.join(", ") }) : t("answered directly")]);
  }
  return rows;
}

function drawSummary() {
  return [
    el("dl.setup-facts", summaryRows().flatMap(([key, value]) => [el("dt", key), el("dd", value)])),
    result("info", t("Nothing is written until you confirm"),
      t("The node then writes config.json and starts with it, without a restart.")),
  ];
}

let errorBox = null;
let stepsList = null;

function showError(err) {
  if (!errorBox) return;
  clear(errorBox).append(result("bad", t("Not yet"), err.message));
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
  stepsList = el("ol.setup-steps", { "aria-label": t("Setup steps") });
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
  }, last ? t("Write and start") : t("Next"));
  // Only on the first step, since a reload loses what the later ones hold.
  const picker = current === 0 && LANGUAGES.length > 1 && el(
    "label.language-picker",
    el("i.bx.bx-globe", { "aria-hidden": "true" }),
    select(language, LANGUAGES.map(({ code, name }) => [code, name]), (code) => {
      rememberLanguage(code);
      location.reload();
    }, { "aria-label": t("Language") }),
  );
  clear(app).append(el("main.setup",
    el("nav", stepsList, picker),
    el("section.setup-card",
      el("h1", step.title),
      step.draw(),
      errorBox,
      el("div.setup-nav",
        el("button.button.button-plain", {
          type: "button",
          disabled: current === 0,
          onclick: () => { current -= 1; render(); },
        }, t("Back")),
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
      el("h1", t("Setup is finished")),
      shown.length > 0 && result("warn", t("Copy these now"), t("They are not shown again.")),
      shown,
      done.notes.map((note) => el("p", note)),
      done.panel_url
        ? el("p", t("The panel starts in a few seconds at "), el("a", { href: done.panel_url }, done.panel_url), ".")
        : el("p", t("The node starts in a few seconds. This page no longer works.")),
    )));
}

// The token is kept out of the log, so a link without one asks for it.
function askForToken(message) {
  let token = "";
  const error = el("p.form-error", { role: "alert", hidden: !message }, message ?? "");
  const box = input("", (value) => { token = value.trim(); }, {
    class: "input mono",
    autocomplete: "off",
    spellcheck: "false",
    required: true,
  });
  clear(app).append(el("main.login", el("form", {
    onsubmit: async (event) => {
      event.preventDefault();
      error.hidden = true;
      try {
        await call("POST", "session", { token });
      } catch (err) {
        error.textContent = err.message;
        error.hidden = false;
        box.select();
        return;
      }
      await start();
    },
  },
  el("h1.setup-title", el("img.brand-mark", { src: "/img/logo.svg", alt: "", width: 38, height: 23 }), t("DitchDDoS setup")),
  el("p", t("Paste the token from the setup-token file in the node's directory, such as /etc/ditchddos/setup-token.")),
  field(t("Setup token"), box),
  error,
  el("button.button.button-primary", { type: "submit" }, t("Continue")))));
  box.focus();
}

async function start() {
  document.title = t("DitchDDoS setup");
  const params = new URLSearchParams(location.search);
  const token = params.get("token");
  if (token) {
    history.replaceState(null, "", "/");
    try {
      await call("POST", "session", { token });
    } catch (err) {
      askForToken(err.message);
      return;
    }
  }
  try {
    state = await call("GET", "state");
  } catch (err) {
    if (err.status === 401) {
      askForToken();
      return;
    }
    clear(app).append(el("main.login", el("p.form-error", err.message)));
    return;
  }
  answers = state.answers;
  // A worker has no panel to finish the rest in.
  quick = answers.role !== "waf-only";
  render();
}

start();
