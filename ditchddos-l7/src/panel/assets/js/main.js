import { api } from "./api.js";
import { clear, el, icon, svg } from "./dom.js";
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

function changeUsername(current) {
  const values = { username: current, password: "" };
  formDialog({
    title: "Change username",
    intro: "This signs out every session, including this one.",
    fields: [
      field("New username", input(current, (value) => { values.username = value; }, {
        autocomplete: "username",
        required: true,
      })),
      field("Password", input("", (value) => { values.password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
    ],
    submit: "Change username",
    onSubmit: async () => {
      await api.changeUsername(values.username, values.password);
      showLogin();
      toast("Username changed. Sign in with the new one.");
    },
  });
}

function showRecoveryCodes(codes) {
  const dialog = el(
    "dialog.dialog",
    el("h2", "Save your recovery codes"),
    el(
      "p",
      "Each code signs in once in place of the authenticator. They are not shown again.",
    ),
    el("ol.recovery-codes", codes.map((code) => el("li", el("code", code)))),
    el(
      "div.dialog-actions",
      el(
        "button.button.button-primary",
        {
          type: "button",
          onclick: () => {
            dialog.close();
            dialog.remove();
          },
        },
        "I have saved them",
      ),
    ),
  );
  document.body.append(dialog);
  dialog.showModal();
}

function enableTotp(setup) {
  let code = "";
  const qr = svg(
    "svg",
    {
      class: "totp-qr",
      viewBox: `0 0 ${setup.qr_size} ${setup.qr_size}`,
      role: "img",
      "aria-label": "QR code for the authenticator app",
    },
    svg("rect", { width: setup.qr_size, height: setup.qr_size, fill: "#fff" }),
    svg("path", { d: setup.qr_path, fill: "#000" }),
  );
  formDialog({
    title: "Scan with your authenticator",
    intro: "Scan the code, or type the key by hand, then enter the six digits it shows.",
    fields: [
      qr,
      el("p.totp-secret", el("code", setup.secret.match(/.{1,4}/g).join(" "))),
      field("Code from the app", input("", (value) => { code = value; }, {
        autocomplete: "one-time-code",
        inputmode: "numeric",
        pattern: "[0-9]{6}",
        required: true,
      })),
    ],
    submit: "Turn on",
    onSubmit: async () => {
      const enabled = await api.totpEnable(code);
      toast("Two-factor sign-in is on.");
      showRecoveryCodes(enabled.recovery_codes);
    },
  });
}

function setUpTotp() {
  let password = "";
  formDialog({
    title: "Set up two-factor sign-in",
    intro: "Every sign-in will then ask for a code from an authenticator app.",
    fields: [
      field("Password", input("", (value) => { password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
    ],
    submit: "Continue",
    onSubmit: async () => {
      const setup = await api.totpSetup(password);
      queueMicrotask(() => enableTotp(setup));
    },
  });
}

function turnOffTotp() {
  const values = { password: "", code: "" };
  formDialog({
    title: "Turn off two-factor sign-in",
    intro: "The recovery codes stop working too.",
    fields: [
      field("Password", input("", (value) => { values.password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
      field("Authenticator or recovery code", input("", (value) => { values.code = value; }, {
        autocomplete: "one-time-code",
        required: true,
      })),
    ],
    submit: "Turn off",
    onSubmit: async () => {
      await api.totpDisable(values.password, values.code);
      toast("Two-factor sign-in is off.");
    },
  });
}

async function showAccount() {
  const account = await api.account();
  const close = () => {
    dialog.close();
    dialog.remove();
  };
  const then = (action) => () => {
    close();
    action();
  };
  const twoFactor = account.totp_enabled
    ? `On, with ${account.recovery_codes_left} recovery codes left.`
    : "Off.";
  const dialog = el(
    "dialog.dialog",
    { oncancel: () => dialog.remove() },
    el("h2", "Account"),
    el("dl.account-facts", el("dt", "Username"), el("dd", account.username),
      el("dt", "Two-factor sign-in"), el("dd", twoFactor)),
    el(
      "div.dialog-actions",
      el("button.button.button-plain", { type: "button", onclick: then(() => changeUsername(account.username)) }, "Change username"),
      el("button.button.button-plain", { type: "button", onclick: then(changePassword) }, "Change password"),
      account.totp_enabled
        ? el("button.button.button-plain", { type: "button", onclick: then(turnOffTotp) }, "Turn off two-factor")
        : el("button.button.button-primary", { type: "button", onclick: then(setUpTotp) }, "Set up two-factor"),
      el("button.button.button-plain", { type: "button", onclick: close }, "Close"),
    ),
  );
  document.body.append(dialog);
  dialog.showModal();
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
          button("Account", async () => showAccount(), { name: "bx-user" }),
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
