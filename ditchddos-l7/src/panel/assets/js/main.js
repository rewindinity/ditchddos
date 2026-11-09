import { api } from "./api.js";
import { clear, el, icon } from "./dom.js";
import { button, confirmDialog, field, input } from "./ui.js";
import * as account from "./views/account.js";
import * as activity from "./views/activity.js";
import * as backup from "./views/backup.js";
import * as certificates from "./views/certificates.js";
import * as challenge from "./views/challenge.js";
import * as domains from "./views/domains.js";
import * as edge from "./views/edge.js";
import * as firewall from "./views/firewall.js";
import * as ipsets from "./views/ipsets.js";
import * as logs from "./views/logs.js";
import * as notifications from "./views/notifications.js";
import * as overview from "./views/overview.js";
import * as settings from "./views/settings.js";
import { isActive } from "./views/underattack.js";
import * as waf from "./views/waf.js";

const BADGE_REFRESH_MS = 30_000;

const VIEWS = [
  ["overview", "Overview", "bx-pulse", overview],
  ["domains", "Domains", "bx-globe", domains],
  ["waf", "WAF rules", "bx-shield-quarter", waf],
  ["challenge", "Captcha & PoW", "bx-key", challenge],
  ["edge", "CORS & headers", "bx-transfer-alt", edge],
  ["ipsets", "IP Sets & Feeds", "bx-network-chart", ipsets],
  ["firewall", "L3/L4 firewall", "bx-block", firewall],
  ["certificates", "Certificates", "bx-lock-alt", certificates],
  ["notifications", "Notifications", "bx-bell", notifications],
  ["logs", "Statistics & logs", "bx-list-ul", logs],
  ["activity", "Activity", "bx-history", activity],
  ["backup", "Backup", "bx-archive", backup],
  ["settings", "Settings", "bx-cog", settings],
  ["account", "Account", "bx-user", account, { hidden: true }],
];

const app = document.getElementById("app");
let leaveView = null;
let unsaved = false;
let currentHash = "";

window.addEventListener("dirty", (event) => {
  unsaved = event.detail;
});

function parseHash() {
  const [name = "overview", ...rest] = location.hash.replace(/^#\/?/, "").split("/");
  return { name: name || "overview", params: rest.map(decodeURIComponent) };
}

function showLogin(message) {
  leaveView?.();
  leaveView = null;
  const values = { username: "", password: "", code: "" };
  const error = el("p.form-error", { role: "alert", hidden: !message }, message ?? "");
  const user = input("", (value) => { values.username = value; }, {
    autocomplete: "username",
    autocapitalize: "none",
    spellcheck: "false",
    required: true,
    autofocus: true,
  });
  const box = input("", (value) => { values.password = value; }, {
    type: "password",
    autocomplete: "current-password",
    required: true,
  });
  const code = input("", (value) => { values.code = value; }, {
    autocomplete: "one-time-code",
    inputmode: "text",
    spellcheck: "false",
  });
  const codeField = field("Authenticator or recovery code", code);
  codeField.hidden = true;

  clear(app).append(
    el(
      "main.login",
      el(
        "form",
        {
          onsubmit: async (event) => {
            event.preventDefault();
            error.hidden = true;
            try {
              await api.login(values.username, values.password, values.code);
              await start();
            } catch (err) {
              error.textContent = err.message;
              error.hidden = false;
              if (err.payload?.totp_required) {
                codeField.hidden = false;
                code.value = "";
                values.code = "";
                code.focus();
              } else {
                box.select();
              }
            }
          },
        },
        el("h1", "DitchDDoS"),
        field("Username", user),
        field("Password", box),
        codeField,
        error,
        el("button.button.button-primary", { type: "submit" }, "Sign in"),
      ),
    ),
  );
  user.focus();
}

function shell(session) {
  const links = VIEWS.filter((view) => !view[4]?.hidden).map(([name, label, iconName]) =>
    el("a", { href: `#/${name}`, "data-view": name }, icon(iconName), el("span", label)),
  );
  const accountLink = el("a.rail-account", { href: "#/account", "data-view": "account" }, icon("bx-user"), el("span", "Account"));
  const uaBadge = el(
    "a.status.status-bad",
    { href: "#/overview", hidden: true, title: "Under Attack mode is active" },
    icon("bx-error"),
    el("span", "Under Attack"),
  );
  const content = el("main.content", { id: "content", tabindex: "-1" });

  clear(app).append(
    el(
      "div.shell",
      el(
        "nav.rail",
        { "aria-label": "Sections" },
        el("a.brand", { href: "#/overview" }, "DitchDDoS"),
        uaBadge,
        el("div.rail-links", links),
        el(
          "div.rail-foot",
          el("p.rail-node", session.node_id),
          accountLink,
          button("Sign out", async () => {
            await api.logout();
            showLogin();
          }, { name: "bx-log-out" }),
        ),
      ),
      content,
    ),
  );
  return { content, links: [...links, accountLink], uaBadge };
}

async function refreshUnderAttackBadge(frame) {
  if (!frame?.uaBadge) return;
  try {
    const ua = await api.underAttack();
    frame.uaBadge.hidden = !(ua.domains ?? []).some(isActive);
  } catch {
    frame.uaBadge.hidden = true;
  }
}

window.addEventListener("under-attack-changed", () => refreshUnderAttackBadge(frame));
// Automatic activations happen without anyone here, so the badge looks again on its own.
setInterval(() => refreshUnderAttackBadge(frame), BADGE_REFRESH_MS);

async function route(frame) {
  const { name, params } = parseHash();
  const view = VIEWS.find(([key]) => key === name) ?? VIEWS[0];

  leaveView?.();
  leaveView = null;
  for (const link of frame.links) {
    if (link.dataset.view === view[0]) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }

  clear(frame.content);
  document.title = `${view[1]} - DitchDDoS`;
  refreshUnderAttackBadge(frame);
  leaveView = (await view[3].render(frame.content, params)) ?? null;
  frame.content.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

let frame = null;

async function onHashChange() {
  if (!frame || location.hash === currentHash) return;
  if (unsaved) {
    const leave = await confirmDialog({
      title: "Discard unsaved changes?",
      body: "Your edits on this page have not been saved.",
      action: "Discard changes",
    });
    if (!leave) {
      history.replaceState(null, "", currentHash);
      return;
    }
    unsaved = false;
  }
  currentHash = location.hash;
  await route(frame);
}

async function start() {
  const session = await api.session();
  if (!session.signed_in) {
    frame = null;
    showLogin();
    return;
  }
  frame = shell(session);
  currentHash = location.hash;
  await route(frame);
}

window.addEventListener("hashchange", onHashChange);
window.addEventListener("beforeunload", (event) => {
  if (unsaved) event.preventDefault();
});
window.addEventListener("signed-out", (event) => {
  frame = null;
  unsaved = false;
  showLogin(event.detail ?? "Your session ended. Sign in again.");
});

start().catch((err) => {
  clear(app).append(el("main.login", el("p.form-error", err.message)));
});
