import { api } from "../api.js";
import { el, svg } from "../dom.js";
import { createPasskey, passkeyError, passkeysAvailable } from "../passkey.js";
import { ago, dateTime } from "../format.js";
import {
  button,
  confirmDialog,
  copyButton,
  empty,
  field,
  formDialog,
  header,
  infoDialog,
  input,
  notice,
  pill,
  section,
  select,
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

const LIFETIMES = [
  ["30", "30 days"],
  ["90", "90 days"],
  ["365", "1 year"],
  ["", "Never expires"],
];

function createToken(reload) {
  const draft = { name: "", scope: "read", days: "90", password: "" };
  formDialog({
    title: "Create an API token",
    intro: "For scripts and monitoring. Send it as Authorization: Bearer <token>. No token can manage this account or other tokens.",
    fields: [
      field("Name", input("", (value) => { draft.name = value; }, { required: true, placeholder: "grafana, deploy script" })),
      field("Access", select("read", [
        ["read", "Read only: statistics, logs and settings"],
        ["write", "Read and change settings"],
      ], (value) => { draft.scope = value; })),
      field("Expires", select("90", LIFETIMES, (value) => { draft.days = value; })),
      field("Your password", input("", (value) => { draft.password = value; }, { type: "password", autocomplete: "current-password", required: true })),
    ],
    submit: "Create token",
    onSubmit: async () => {
      const created = await api.createApiToken({
        name: draft.name,
        scope: draft.scope,
        expires_in_days: draft.days ? Number(draft.days) : null,
        password: draft.password,
      });
      infoDialog(
        "Copy the token now",
        el("p", "It is shown only this once; only a digest of it is kept."),
        el("p.secret-once", created.token),
        copyButton(created.token, "Copy token"),
      );
      await reload();
    },
  });
}

function tokensTable(tokens, reload) {
  if (tokens.length === 0) return empty("No API tokens", "Create one to read statistics or change settings from a script.");
  return table(
    [
      { title: "Name", cell: (token) => el("strong", token.name) },
      { title: "Access", cell: (token) => (token.scope === "write" ? pill("warn", "Read and write") : pill("good", "Read only")) },
      { title: "Created", cell: (token) => dateTime(token.created) },
      {
        title: "Expires",
        cell: (token) => token.expired
          ? pill("bad", "Expired")
          : token.expires ? dateTime(token.expires) : "Never",
      },
      { title: "Last used", cell: (token) => (token.last_used ? ago(token.last_used) : el("span.hint", "Not since the panel started")) },
      {
        title: "",
        cell: (token) => button("Revoke", async () => {
          const sure = await confirmDialog({
            title: `Revoke ${token.name}?`,
            body: "Anything using it is refused from now on.",
            action: "Revoke token",
          });
          if (!sure) return;
          await api.revokeApiToken(token.id);
          toast(`Revoked ${token.name}`);
          await reload();
        }, { name: "bx-x" }),
      },
    ],
    tokens,
    { rowKey: (token) => token.id },
  );
}

function newRecoveryCodes(onDone) {
  const values = { password: "", code: "" };
  formDialog({
    title: "New recovery codes",
    intro: "The codes you have now stop working.",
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
    submit: "Make new codes",
    onSubmit: async () => {
      const made = await api.regenerateRecoveryCodes(values.password, values.code);
      queueMicrotask(() => showRecoveryCodes(made.recovery_codes, onDone));
    },
  });
}

function addPasskey(onDone) {
  const values = { password: "", name: "" };
  formDialog({
    title: "Add a passkey",
    intro: "Your browser then asks for a security key, a fingerprint, a face or a device PIN.",
    fields: [
      field("Name", input("", (value) => { values.name = value; }, { placeholder: "Laptop, YubiKey, phone", maxlength: 64 })),
      field("Password", input("", (value) => { values.password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
    ],
    submit: "Continue",
    onSubmit: async () => {
      const options = await api.passkeyCreationOptions(values.password);
      let created;
      try {
        created = await createPasskey(options);
      } catch (err) {
        throw new Error(passkeyError(err));
      }
      await api.registerPasskey({ name: values.name.trim(), ...created });
      toast("Passkey added. Sign-in now asks for it or another second factor.");
      await onDone?.();
    },
  });
}

function removePasskey(passkey, onDone) {
  let password = "";
  formDialog({
    title: `Remove ${passkey.name}?`,
    intro: "It can no longer sign in or confirm a sign-in.",
    fields: [
      field("Password", input("", (value) => { password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
    ],
    submit: "Remove passkey",
    onSubmit: async () => {
      await api.removePasskey(passkey.id, password);
      toast(`Removed ${passkey.name}`);
      await onDone?.();
    },
  });
}

function passkeysSection(account, reload) {
  const supported = passkeysAvailable();
  return section(
    "Passkeys",
    "Security keys, Touch ID, Windows Hello or a phone. With any passkey, a password sign-in needs it or an authenticator code too. One that checks your fingerprint or PIN also signs in on its own.",
    supported
      ? ""
      : notice("warn", "This browser cannot use passkeys here", "Passkeys need the panel opened by its host name over HTTPS, or on localhost."),
    account.passkeys.length === 0
      ? empty("No passkeys", "Add one to sign in without typing the password, or as a second factor.")
      : table(
          [
            { title: "Name", cell: (passkey) => el("div", el("strong", passkey.name), el("div.hint", passkey.rp_id)) },
            {
              title: "Use",
              cell: (passkey) => (passkey.user_verified ? pill("good", "Signs in alone") : pill("idle", "Second factor")),
            },
            { title: "Added", cell: (passkey) => dateTime(passkey.created) },
            { title: "Last used", cell: (passkey) => (passkey.last_used ? ago(passkey.last_used) : "Never") },
            {
              title: "",
              cell: (passkey) => button("Remove", async () => removePasskey(passkey, reload), { kind: "quiet", name: "bx-trash" }),
            },
          ],
          account.passkeys,
          { rowKey: (passkey) => passkey.id },
        ),
    supported && button("Add passkey", async () => addPasskey(reload), { kind: "primary", name: "bx-fingerprint" }),
  );
}

export async function render(root) {
  const body = el("div");
  async function reload() {
    let account;
    let sessions;
    let tokens;
    try {
      [account, { sessions }, tokens] = await Promise.all([api.account(), api.sessions(), api.apiTokens()]);
    } catch (err) {
      body.replaceChildren(notice("bad", "The account could not be loaded", err.message));
      return;
    }
    const methods = [
      account.totp_enabled && `authenticator app, ${account.recovery_codes_left} recovery codes left`,
      account.passkeys.length > 0 && `${account.passkeys.length} passkey${account.passkeys.length === 1 ? "" : "s"}`,
    ].filter(Boolean);
    const twoFactor = methods.length > 0
      ? `On: ${methods.join("; ")}.`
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
            : button(account.passkeys.length > 0 ? "Add authenticator app" : "Set up two-factor", async () => setUpTotp(reload), {
                kind: "primary",
                name: "bx-shield-quarter",
              }),
          account.totp_enabled && button("New recovery codes", async () => newRecoveryCodes(reload), { name: "bx-refresh" }),
        ),
      ),
      passkeysSection(account, reload),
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
      section(
        "API tokens",
        "Each token signs requests to /api from outside a browser. Revoke one the moment it may have leaked; a password reset from the console revokes them all.",
        tokensTable(tokens, reload),
        button("Create token", async () => createToken(reload), { kind: "primary", name: "bx-key" }),
      ),
    );
  }
  root.append(header("Account", "Your sign-in, two-factor authentication, passkeys, sessions and API tokens. Theme and accent are under Settings."), body);
  await reload();
  return null;
}
