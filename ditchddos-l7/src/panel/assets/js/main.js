import { api } from "./api.js";
import { clear, el, icon } from "./dom.js";
import { button, confirmDialog, field, formDialog, input, toast } from "./ui.js";
import * as challenge from "./views/challenge.js";
import * as domains from "./views/domains.js";
import * as firewall from "./views/firewall.js";
import * as ipsets from "./views/ipsets.js";
import * as logs from "./views/logs.js";
import * as overview from "./views/overview.js";
import * as waf from "./views/waf.js";

const VIEWS = [
  ["overview", "Overview", "bx-pulse", overview],
  ["domains", "Domains", "bx-globe", domains],
  ["waf", "WAF rules", "bx-shield-quarter", waf],
  ["challenge", "Captcha & PoW", "bx-key", challenge],
  ["ipsets", "IP sets", "bx-network-chart", ipsets],
  ["firewall", "L3/L4 firewall", "bx-block", firewall],
  ["logs", "Statistics & logs", "bx-list-ul", logs],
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
  let password = "";
  const error = el("p.form-error", { role: "alert", hidden: !message }, message ?? "");
  const box = input("", (value) => { password = value; }, {
    type: "password",
    autocomplete: "current-password",
    required: true,
    autofocus: true,
  });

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
              await api.login(password);
              await start();
            } catch (err) {
              error.textContent = err.message;
              error.hidden = false;
              box.select();
            }
          },
        },
        el("h1", "DitchDDoS"),
        field("Panel password", box),
        error,
        el("button.button.button-primary", { type: "submit" }, "Sign in"),
      ),
    ),
  );
  box.focus();
}

function changePassword() {
  const values = { current: "", next: "" };
  formDialog({
    title: "Change password",
    intro: "This signs out every session, including this one.",
    fields: [
      field("Current password", input("", (value) => { values.current = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
      field("New password", input("", (value) => { values.next = value; }, {
        type: "password",
        autocomplete: "new-password",
        required: true,
        minlength: 12,
      }), "Use at least 12 characters."),
    ],
    submit: "Change password",
    onSubmit: async () => {
      await api.changePassword(values.current, values.next);
      showLogin();
      toast("Password changed. Sign in with the new one.");
    },
  });
}

function shell(session) {
  const links = VIEWS.map(([name, label, iconName]) =>
    el("a", { href: `#/${name}`, "data-view": name }, icon(iconName), el("span", label)),
  );
  const content = el("main.content", { id: "content", tabindex: "-1" });

  clear(app).append(
    el(
      "div.shell",
      el(
        "nav.rail",
        { "aria-label": "Sections" },
        el("a.brand", { href: "#/overview" }, "DitchDDoS"),
        el("div.rail-links", links),
        el(
          "div.rail-foot",
          el("p.rail-node", session.node_id),
          button("Change password", async () => changePassword(), { name: "bx-lock-alt" }),
          button("Sign out", async () => {
            await api.logout();
            showLogin();
          }, { name: "bx-log-out" }),
        ),
      ),
      content,
    ),
  );
  return { content, links };
}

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
window.addEventListener("signed-out", () => {
  frame = null;
  unsaved = false;
  showLogin("Your session ended. Sign in again.");
});

start().catch((err) => {
  clear(app).append(el("main.login", el("p.form-error", err.message)));
});
