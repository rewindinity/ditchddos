import { api } from "../api.js";
import { el, svg } from "../dom.js";
import { ago, dateTime } from "../format.js";
import {
  button,
  confirmDialog,
  field,
  formDialog,
  header,
  input,
  notice,
  section,
  statusDot,
  table,
  toast,
} from "../ui.js";

// The shell shows the sign-in form with this message.
function signedOut(message) {
  window.dispatchEvent(new CustomEvent("signed-out", { detail: message }));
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
      signedOut("Username changed. Sign in with the new one.");
    },
  });
}

function showRecoveryCodes(codes, onDone) {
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
            onDone?.();
          },
        },
        "I have saved them",
      ),
    ),
  );
  document.body.append(dialog);
  dialog.showModal();
}

function enableTotp(setup, onDone) {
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
      showRecoveryCodes(enabled.recovery_codes, onDone);
    },
  });
}

function setUpTotp(onDone) {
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
      queueMicrotask(() => enableTotp(setup, onDone));
    },
  });
}

function turnOffTotp(onDone) {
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
      await onDone?.();
    },
  });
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
      signedOut("Password changed. Sign in with the new one.");
    },
  });
}


function sessionsTable(sessions, reload) {
  return table(
    [
      {
        title: "Signed in",
        cell: (session) => el("div", dateTime(session.created_at), session.current && el("div", statusDot("good", "This session"))),
      },
      { title: "Last used", cell: (session) => ago(session.last_seen) },
      { title: "From", mono: true, cell: (session) => session.address ?? "Unknown" },
      { title: "Browser", cell: (session) => el("span.session-agent", session.user_agent || "Not sent") },
      {
        title: "",
        cell: (session) =>
          session.current
            ? ""
            : button("Sign out", async () => {
                await api.endSession(session.id);
                toast("That session is signed out");
                await reload();
              }, { name: "bx-log-out" }),
      },
    ],
    sessions,
    { rowKey: (session) => session.id },
  );
}

export async function render(root) {
  const body = el("div");
  async function reload() {
    let account;
    let sessions;
    try {
      [account, { sessions }] = await Promise.all([api.account(), api.sessions()]);
    } catch (err) {
      body.replaceChildren(notice("bad", "The account could not be loaded", err.message));
      return;
    }
    const twoFactor = account.totp_enabled
      ? `On, with ${account.recovery_codes_left} recovery codes left.`
      : "Off. Anyone with the password can sign in.";
    body.replaceChildren(
      section(
        "Sign-in",
        "The single administrator of this panel. Renaming or a new password signs out every session.",
        el("dl.account-facts", el("dt", "Username"), el("dd", account.username), el("dt", "Two-factor sign-in"), el("dd", twoFactor)),
        el(
          "div.table-tools",
          button("Change username", async () => changeUsername(account.username), { name: "bx-user" }),
          button("Change password", async () => changePassword(), { name: "bx-lock-alt" }),
          account.totp_enabled
            ? button("Turn off two-factor", async () => turnOffTotp(reload), { name: "bx-shield-x" })
            : button("Set up two-factor", async () => setUpTotp(reload), { kind: "primary", name: "bx-shield-quarter" }),
        ),
      ),
      section(
        "Sessions",
        "Browsers signed in to this panel. They last until they expire, sign out, or the password changes.",
        sessionsTable(sessions, reload),
        button("Sign out everywhere", async () => {
          const sure = await confirmDialog({
            title: "Sign out every session?",
            body: "Every browser, this one included, has to sign in again.",
            action: "Sign out everywhere",
          });
          if (!sure) return;
          await api.endAllSessions();
          signedOut("Every session is signed out. Sign in again.");
        }, { kind: "danger", name: "bx-log-out" }),
      ),
    );
  }
  root.append(header("Account", null), body);
  await reload();
  return null;
}
