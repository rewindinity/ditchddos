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
  linesInput,
  matrixRow,
  notice,
  pill,
  section,
  segmented,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";
import { t, tn } from "../i18n.js";

// The shell shows the sign-in form with this message.
function signedOut(message) {
  window.dispatchEvent(new CustomEvent("signed-out", { detail: message }));
}

function changeUsername(current) {
  const values = { username: current, password: "" };
  formDialog({
    title: t("Change username"),
    intro: t("This signs out every session, including this one."),
    fields: [
      field(t("New username"), input(current, (value) => { values.username = value; }, {
        autocomplete: "username",
        required: true,
      })),
      field(t("Password"), input("", (value) => { values.password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
    ],
    submit: t("Change username"),
    onSubmit: async () => {
      await api.changeUsername(values.username, values.password);
      signedOut(t("Username changed. Sign in with the new one."));
    },
  });
}

function showRecoveryCodes(codes, onDone) {
  const dialog = el(
    "dialog.dialog",
    el("h2", t("Save your recovery codes")),
    el(
      "p",
      t("Each code signs in once in place of the authenticator. They are not shown again."),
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
        t("I have saved them"),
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
      "aria-label": t("QR code for the authenticator app"),
    },
    svg("rect", { width: setup.qr_size, height: setup.qr_size, fill: "#fff" }),
    svg("path", { d: setup.qr_path, fill: "#000" }),
  );
  formDialog({
    title: t("Scan with your authenticator"),
    intro: t("Scan the code, or type the key by hand, then enter the six digits it shows."),
    fields: [
      qr,
      el("p.totp-secret", el("code", setup.secret.match(/.{1,4}/g).join(" "))),
      field(t("Code from the app"), input("", (value) => { code = value; }, {
        autocomplete: "one-time-code",
        inputmode: "numeric",
        pattern: "[0-9]{6}",
        required: true,
      })),
    ],
    submit: t("Turn on"),
    onSubmit: async () => {
      const enabled = await api.totpEnable(code);
      toast(t("Two-factor sign-in is on."));
      showRecoveryCodes(enabled.recovery_codes, onDone);
    },
  });
}

function setUpTotp(onDone) {
  let password = "";
  formDialog({
    title: t("Set up two-factor sign-in"),
    intro: t("Every sign-in will then ask for a code from an authenticator app."),
    fields: [
      field(t("Password"), input("", (value) => { password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
    ],
    submit: t("Continue"),
    onSubmit: async () => {
      const setup = await api.totpSetup(password);
      queueMicrotask(() => enableTotp(setup, onDone));
    },
  });
}

function turnOffTotp(onDone) {
  const values = { password: "", code: "" };
  formDialog({
    title: t("Turn off two-factor sign-in"),
    intro: t("The recovery codes stop working too."),
    fields: [
      field(t("Password"), input("", (value) => { values.password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
      field(t("Authenticator or recovery code"), input("", (value) => { values.code = value; }, {
        autocomplete: "one-time-code",
        required: true,
      })),
    ],
    submit: t("Turn off"),
    onSubmit: async () => {
      await api.totpDisable(values.password, values.code);
      toast(t("Two-factor sign-in is off."));
      await onDone?.();
    },
  });
}

function changePassword() {
  const values = { current: "", next: "", endPasskeys: true, endTokens: false };
  formDialog({
    title: t("Change password"),
    intro: t("This signs out every session, including this one."),
    fields: [
      field(t("Current password"), input("", (value) => { values.current = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
      field(t("New password"), input("", (value) => { values.next = value; }, {
        type: "password",
        autocomplete: "new-password",
        required: true,
        minlength: 12,
      }), t("Use at least 12 characters.")),
      toggle(values.endPasskeys, (value) => { values.endPasskeys = value; }, t("Remove passkeys"),
        t("A passkey someone else registered would still sign in after the change.")),
      toggle(values.endTokens, (value) => { values.endTokens = value; }, t("Revoke API tokens"),
        t("Scripts and integrations that use them stop working.")),
    ],
    submit: t("Change password"),
    onSubmit: async () => {
      await api.changePassword(values.current, values.next, values.endPasskeys, values.endTokens);
      signedOut(t("Password changed. Sign in with the new one."));
    },
  });
}


function sessionsTable(sessions, reload) {
  return table(
    [
      {
        title: t("Signed in"),
        cell: (session) => el("div", dateTime(session.created_at), session.current && el("div", statusDot("good", t("This session")))),
      },
      { title: t("Last used"), cell: (session) => ago(session.last_seen) },
      { title: t("From"), mono: true, cell: (session) => session.address ?? t("Unknown") },
      { title: t("Browser"), cell: (session) => el("span.session-agent", session.user_agent || t("Not sent")) },
      {
        title: "",
        cell: (session) =>
          session.current
            ? ""
            : button(t("Sign out"), async () => {
                await api.endSession(session.id);
                toast(t("That session is signed out"));
                await reload();
              }, { name: "bx-log-out" }),
      },
    ],
    sessions,
    { rowKey: (session) => session.id },
  );
}

const LIFETIMES = [
  ["30", t("30 days")],
  ["90", t("90 days")],
  ["365", t("1 year")],
  ["", t("Never expires")],
];

// The order and names match the `ApiArea` values the server takes.
const AREAS = [
  ["stats", () => t("Statistics"), () => t("Overview, analytics, request logs and traffic per domain.")],
  ["reports", () => t("DDoS reports"), () => t("Attack reports and their retention.")],
  ["activity", () => t("Activity"), () => t("The log of changes made in the panel.")],
  ["domains", () => t("Domains"), () => t("Domain settings: proxy, WAF, challenges, limits, CORS and headers.")],
  ["cache", () => t("Cache"), () => t("Cached entries, cache rule tests and purges.")],
  ["certificates", () => t("Certificates"), () => t("Certificates, TLS policies, uploads and renewals.")],
  ["under_attack", () => t("Under Attack mode"), () => t("Turn Under Attack mode on or off, globally or per domain.")],
  ["bans", () => t("Bans"), () => t("Manual and automatic bans, and flushing them.")],
  ["threats", () => t("Threats"), () => t("Reported threats and their reporting settings.")],
  ["xdp", () => t("XDP firewall"), () => t("XDP limits, SYN proxy, QUIC, trusted networks and drop counters.")],
  ["datasets", () => t("Data sets"), () => t("Feeds, countries, ASNs, IP sets and user-agent sets.")],
  ["notifications", () => t("Notifications"), () => t("Alert channels and test messages.")],
  ["settings", () => t("Settings"), () => t("Node settings, telemetry, JA4, scan protection, pages and templates.")],
  ["system", () => t("Panel access and cluster"), () => t("Panel host, TLS and allow list, cluster settings and key rotation. Write only.")],
  ["backup", () => t("Backup"), () => t("Exports and restore points. Write restores whole configurations and exports secrets, so it equals full access.")],
  ["captures", () => t("Packet captures"), () => t("Starting, downloading and deleting captures, which hold the first bytes of every captured packet.")],
  ["simulation", () => t("Attack simulation"), () => t("Running the protection checks against this node or a peer. Never part of full access.")],
];
const OPT_IN = new Set(["simulation"]);
const WRITE_ONLY = new Set(["system"]);

function everything(access) {
  return Object.fromEntries(AREAS.filter(([area]) => !OPT_IN.has(area)).map(([area]) => [area, WRITE_ONLY.has(area) && access === "read" ? "" : access]));
}

function permissionMatrix(draft) {
  const rows = el("div.matrix");
  const levels = (area) => [
    ["", t("No access")],
    ...(WRITE_ONLY.has(area) ? [] : [["read", t("Read")]]),
    ["write", t("Write")],
  ];
  const draw = () => {
    rows.replaceChildren(...AREAS.map(([area, name, hint]) =>
      matrixRow(name(), hint(), segmented(draft.permissions[area] ?? "", levels(area), (value) => {
        draft.permissions[area] = value;
      }, name())),
    ));
  };
  const preset = (label, permissions) => button(label, () => {
    draft.permissions = permissions();
    draw();
  });
  draw();
  return el(
    "div",
    el("div.token-presets", preset(t("Read everything"), () => everything("read")), preset(t("Full access"), () => everything("write")), preset(t("Clear"), () => ({}))),
    rows,
  );
}

function granted(permissions) {
  return Object.fromEntries(Object.entries(permissions).filter(([, access]) => access));
}

function tokenFields(draft) {
  return [
    field(t("Name"), input(draft.name, (value) => { draft.name = value; }, { required: true, placeholder: t("grafana, deploy script") })),
    ...accessFields(draft),
  ];
}

function accessFields(draft, user = false) {
  return [
    el("div.field", el("label", t("Permissions")), permissionMatrix(draft)),
    field(
      t("Limit to domains"),
      linesInput(draft.domains, (values) => { draft.domains = values; }, { placeholder: "shop.example" }),
      user
        ? t("One per line. A limited user sees only these domains and none of the pages that span all of them.")
        : t("One per line. A limited token reaches only these domains and refuses routes that span all of them."),
    ),
    field(
      t("Accept only from"),
      linesInput(draft.networks, (values) => { draft.networks = values; }, { placeholder: "203.0.113.0/24" }),
      t("Addresses or subnets, one per line. Empty accepts any address the panel lets in."),
    ),
  ];
}

function userDialog(user, reload) {
  const draft = user
    ? { ...user, permissions: { ...user.permissions }, domains: [...user.domains], networks: [...user.networks], password: "", admin: "" }
    : { username: "", permissions: everything("read"), domains: [], networks: [], disabled: false, password: "", admin: "" };
  formDialog({
    title: user ? t("Edit {name}", { name: user.username }) : t("Add a panel user"),
    intro: t("They sign in with their own name and password and see only the areas and domains given here. Account settings, API tokens and other users stay yours."),
    fields: [
      field(t("Username"), input(draft.username, (value) => { draft.username = value.trim(); }, { required: true, autocapitalize: "none", spellcheck: "false" })),
      field(
        user ? t("New password") : t("Password"),
        input("", (value) => { draft.password = value; }, { type: "password", autocomplete: "new-password", minlength: 12, required: !user }),
        user ? t("Leave empty to keep theirs. Use at least 12 characters.") : t("Use at least 12 characters. Give it to them yourself; they can change it later."),
      ),
      ...accessFields(draft, true),
      user && toggle(draft.disabled, (on) => { draft.disabled = on; }, t("Disabled"), t("Keeps the user but signs them out and refuses their sign-in.")),
      field(t("Your password"), input("", (value) => { draft.admin = value; }, { type: "password", autocomplete: "current-password", required: !user }),
        user ? t("Only needed to set a new password for them.") : null),
    ].filter(Boolean),
    submit: user ? t("Save") : t("Add user"),
    onSubmit: async () => {
      const body = {
        username: draft.username,
        permissions: granted(draft.permissions),
        domains: draft.domains,
        networks: draft.networks,
      };
      if (user) {
        body.disabled = draft.disabled;
        if (draft.password) {
          body.password = draft.password;
          body.admin_password = draft.admin;
        }
        await api.changePanelUser(user.id, body);
        toast(t("Saved {name}", { name: draft.username }));
      } else {
        await api.createPanelUser({ ...body, password: draft.password, admin_password: draft.admin });
        toast(t("Added {name}", { name: draft.username }));
      }
      await reload();
    },
  });
}

function usersTable(users, reload) {
  if (users.length === 0) return empty(t("No other users"), t("Add one for each person who helps run this panel, with only what they need."));
  return table(
    [
      { title: t("Username"), cell: (user) => el("div.domain-cell", el("strong", user.username), user.disabled && pill("idle", t("Disabled"))) },
      { title: t("Access"), cell: accessPills },
      { title: t("Created"), cell: (user) => dateTime(user.created) },
      {
        title: "",
        cell: (user) => el(
          "div.row-actions",
          button("", () => userDialog(user, reload), { name: "bx-edit", title: t("Edit {name}", { name: user.username }), kind: "quiet" }),
          button("", async () => {
            const sure = await confirmDialog({
              title: t("Remove {name}?", { name: user.username }),
              body: t("They are signed out and cannot sign in again."),
              action: t("Remove user"),
            });
            if (!sure) return;
            await api.deletePanelUser(user.id);
            toast(t("Removed {name}", { name: user.username }));
            await reload();
          }, { name: "bx-trash", title: t("Remove user"), kind: "quiet" }),
        ),
      },
    ],
    users,
    { rowKey: (user) => user.id },
  );
}

function changeOwnPassword() {
  const values = { current: "", next: "" };
  formDialog({
    title: t("Change password"),
    intro: t("This signs out every session, including this one."),
    fields: [
      field(t("Current password"), input("", (value) => { values.current = value; }, { type: "password", autocomplete: "current-password", required: true })),
      field(t("New password"), input("", (value) => { values.next = value; }, {
        type: "password",
        autocomplete: "new-password",
        required: true,
        minlength: 12,
      }), t("Use at least 12 characters.")),
    ],
    submit: t("Change password"),
    onSubmit: async () => {
      await api.changeOwnPassword(values.current, values.next);
      signedOut(t("Password changed. Sign in with the new one."));
    },
  });
}

// A panel user's own page: what they may do, and their password.
function userAccount(account) {
  const areas = AREAS.filter(([area]) => account.permissions[area]).map(([area, name]) =>
    matrixRow(name(), "", pill(account.permissions[area] === "write" ? "warn" : "good", account.permissions[area] === "write" ? t("Write") : t("Read"))),
  );
  return [
    section(
      t("Sign-in"),
      t("Your account on this panel. Its admin decides what you may see and change."),
      el("dl.account-facts", el("dt", t("Username")), el("dd", account.username)),
      el("div.table-tools", button(t("Change password"), async () => changeOwnPassword(), { name: "bx-lock-alt" })),
    ),
    section(
      t("Your access"),
      account.domains.length > 0
        ? t("Only these domains: {domains}.", { domains: account.domains.join(", ") })
        : t("Every domain."),
      el("div.matrix", areas),
    ),
  ];
}

function createToken(reload) {
  const draft = { name: "", permissions: everything("read"), domains: [], networks: [], days: "90", password: "" };
  formDialog({
    title: t("Create an API token"),
    intro: t("For scripts and monitoring. Send it as Authorization: Bearer <token>. No token can manage this account or other tokens."),
    fields: [
      ...tokenFields(draft),
      field(t("Expires"), select("90", LIFETIMES, (value) => { draft.days = value; })),
      field(t("Your password"), input("", (value) => { draft.password = value; }, { type: "password", autocomplete: "current-password", required: true })),
    ],
    submit: t("Create token"),
    onSubmit: async () => {
      const created = await api.createApiToken({
        name: draft.name,
        permissions: granted(draft.permissions),
        domains: draft.domains,
        networks: draft.networks,
        expires_in_days: draft.days ? Number(draft.days) : null,
        password: draft.password,
      });
      infoDialog(
        t("Copy the token now"),
        el("p", t("It is shown only this once; only a digest of it is kept.")),
        el("p.secret-once", created.token),
        copyButton(created.token, t("Copy token")),
      );
      await reload();
    },
  });
}

function editToken(token, reload) {
  const draft = {
    name: token.name,
    permissions: { ...token.permissions },
    domains: [...token.domains],
    networks: [...token.networks],
    password: "",
  };
  formDialog({
    title: t("Edit {name}", { name: token.name }),
    intro: t("The secret stays the same; only what the token may do changes."),
    fields: [
      ...tokenFields(draft),
      field(t("Your password"), input("", (value) => { draft.password = value; }, { type: "password", autocomplete: "current-password", required: true })),
    ],
    submit: t("Save"),
    onSubmit: async () => {
      await api.changeApiToken(token.id, {
        name: draft.name,
        permissions: granted(draft.permissions),
        domains: draft.domains,
        networks: draft.networks,
        password: draft.password,
      });
      toast(t("Saved {name}", { name: draft.name }));
      await reload();
    },
  });
}

function accessPills(token) {
  const levels = Object.values(token.permissions);
  const writes = levels.filter((access) => access === "write").length;
  const reads = levels.length - writes;
  const pills = [];
  if (writes === AREAS.length) pills.push(pill("warn", t("Full access")));
  else {
    if (writes > 0) pills.push(pill("warn", tn(writes, "Changes {n} area", "Changes {n} areas")));
    if (writes === 0 && reads >= AREAS.length - WRITE_ONLY.size) pills.push(pill("good", t("Read only")));
    else if (reads > 0) pills.push(pill("good", tn(reads, "Reads {n} area", "Reads {n} areas")));
  }
  if (token.domains.length > 0) pills.push(pill("idle", tn(token.domains.length, "{n} domain", "{n} domains")));
  if (token.networks.length > 0) pills.push(pill("idle", tn(token.networks.length, "{n} network", "{n} networks")));
  return el("div.token-access", pills);
}

function tokensTable(tokens, reload) {
  if (tokens.length === 0) return empty(t("No API tokens"), t("Create one to read statistics or change settings from a script."));
  return table(
    [
      { title: t("Name"), cell: (token) => el("strong", token.name) },
      { title: t("Access"), cell: accessPills },
      { title: t("Created"), cell: (token) => dateTime(token.created) },
      {
        title: t("Expires"),
        cell: (token) => token.expired
          ? pill("bad", t("Expired"))
          : token.expires ? dateTime(token.expires) : t("Never"),
      },
      { title: t("Last used"), cell: (token) => (token.last_used ? ago(token.last_used) : el("span.hint", t("Not since the panel started"))) },
      {
        title: "",
        cell: (token) => el(
          "div.row-actions",
          button("", () => editToken(token, reload), { name: "bx-edit", title: t("Edit {name}", { name: token.name }), kind: "quiet" }),
          button("", async () => {
            const sure = await confirmDialog({
              title: t("Revoke {name}?", { name: token.name }),
              body: t("Anything using it is refused from now on."),
              action: t("Revoke token"),
            });
            if (!sure) return;
            await api.revokeApiToken(token.id);
            toast(t("Revoked {name}", { name: token.name }));
            await reload();
          }, { name: "bx-x", title: t("Revoke token"), kind: "quiet" }),
        ),
      },
    ],
    tokens,
    { rowKey: (token) => token.id },
  );
}

function newRecoveryCodes(onDone) {
  const values = { password: "", code: "" };
  formDialog({
    title: t("New recovery codes"),
    intro: t("The codes you have now stop working."),
    fields: [
      field(t("Password"), input("", (value) => { values.password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
      field(t("Authenticator or recovery code"), input("", (value) => { values.code = value; }, {
        autocomplete: "one-time-code",
        required: true,
      })),
    ],
    submit: t("Make new codes"),
    onSubmit: async () => {
      const made = await api.regenerateRecoveryCodes(values.password, values.code);
      queueMicrotask(() => showRecoveryCodes(made.recovery_codes, onDone));
    },
  });
}

function addPasskey(onDone) {
  const values = { password: "", name: "" };
  formDialog({
    title: t("Add a passkey"),
    intro: t("Your browser then asks for a security key, a fingerprint, a face or a device PIN."),
    fields: [
      field(t("Name"), input("", (value) => { values.name = value; }, { placeholder: t("Laptop, YubiKey, phone"), maxlength: 64 })),
      field(t("Password"), input("", (value) => { values.password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
    ],
    submit: t("Continue"),
    onSubmit: async () => {
      const options = await api.passkeyCreationOptions(values.password);
      let created;
      try {
        created = await createPasskey(options);
      } catch (err) {
        throw new Error(passkeyError(err));
      }
      await api.registerPasskey({ name: values.name.trim(), ...created });
      toast(t("Passkey added. Sign-in now asks for it or another second factor."));
      await onDone?.();
    },
  });
}

function removePasskey(passkey, onDone) {
  let password = "";
  formDialog({
    title: t("Remove {name}?", { name: passkey.name }),
    intro: t("It can no longer sign in or confirm a sign-in."),
    fields: [
      field(t("Password"), input("", (value) => { password = value; }, {
        type: "password",
        autocomplete: "current-password",
        required: true,
      })),
    ],
    submit: t("Remove passkey"),
    onSubmit: async () => {
      await api.removePasskey(passkey.id, password);
      toast(t("Removed {name}", { name: passkey.name }));
      await onDone?.();
    },
  });
}

function passkeysSection(account, reload) {
  const supported = passkeysAvailable();
  return section(
    t("Passkeys"),
    t("Security keys, Touch ID, Windows Hello or a phone. With any passkey, a password sign-in needs it or an authenticator code too. One that checks your fingerprint or PIN also signs in on its own."),
    supported
      ? ""
      : notice("warn", t("This browser cannot use passkeys here"), t("Passkeys need the panel opened by its host name over HTTPS, or on localhost.")),
    account.passkeys.length === 0
      ? empty(t("No passkeys"), t("Add one to sign in without typing the password, or as a second factor."))
      : table(
          [
            { title: t("Name"), cell: (passkey) => el("div", el("strong", passkey.name), el("div.hint", passkey.rp_id)) },
            {
              title: t("Use"),
              cell: (passkey) => (passkey.user_verified ? pill("good", t("Signs in alone")) : pill("idle", t("Second factor"))),
            },
            { title: t("Added"), cell: (passkey) => dateTime(passkey.created) },
            { title: t("Last used"), cell: (passkey) => (passkey.last_used ? ago(passkey.last_used) : t("Never")) },
            {
              title: "",
              cell: (passkey) => button(t("Remove"), async () => removePasskey(passkey, reload), { kind: "quiet", name: "bx-trash" }),
            },
          ],
          account.passkeys,
          { rowKey: (passkey) => passkey.id },
        ),
    supported && button(t("Add passkey"), async () => addPasskey(reload), { kind: "primary", name: "bx-fingerprint" }),
  );
}

export async function render(root) {
  const body = el("div");
  async function reload() {
    let account;
    let sessions;
    let tokens;
    let users;
    try {
      account = await api.account();
      if (account.user) {
        head.querySelector(".intro").textContent = t("Your sign-in and what the panel's admin lets you see and change. Theme and language are in the top bar.");
        body.replaceChildren(...userAccount(account));
        return;
      }
      [{ sessions }, tokens, users] = await Promise.all([api.sessions(), api.apiTokens(), api.panelUsers()]);
    } catch (err) {
      body.replaceChildren(notice("bad", t("The account could not be loaded"), err.message));
      return;
    }
    const methods = [
      account.totp_enabled && tn(account.recovery_codes_left, "authenticator app, {n} recovery code left", "authenticator app, {n} recovery codes left"),
      account.passkeys.length > 0 && tn(account.passkeys.length, "{n} passkey", "{n} passkeys"),
    ].filter(Boolean);
    const twoFactor = methods.length > 0
      ? t("On: {methods}.", { methods: methods.join("; ") })
      : t("Off. Anyone with the password can sign in.");
    body.replaceChildren(
      section(
        t("Sign-in"),
        t("The administrator of this panel. Renaming or a new password signs out every session."),
        el("dl.account-facts", el("dt", t("Username")), el("dd", account.username), el("dt", t("Two-factor sign-in")), el("dd", twoFactor)),
        el(
          "div.table-tools",
          button(t("Change username"), async () => changeUsername(account.username), { name: "bx-user" }),
          button(t("Change password"), async () => changePassword(), { name: "bx-lock-alt" }),
          account.totp_enabled
            ? button(t("Turn off two-factor"), async () => turnOffTotp(reload), { name: "bx-shield-x" })
            : button(account.passkeys.length > 0 ? t("Add authenticator app") : t("Set up two-factor"), async () => setUpTotp(reload), {
                kind: "primary",
                name: "bx-shield-quarter",
              }),
          account.totp_enabled && button(t("New recovery codes"), async () => newRecoveryCodes(reload), { name: "bx-refresh" }),
        ),
      ),
      passkeysSection(account, reload),
      section(
        t("Sessions"),
        t("Browsers signed in to this panel. They last until they expire, sign out, or the password changes."),
        sessionsTable(sessions, reload),
        button(t("Sign out everywhere"), async () => {
          const sure = await confirmDialog({
            title: t("Sign out every session?"),
            body: t("Every browser, this one included, has to sign in again."),
            action: t("Sign out everywhere"),
          });
          if (!sure) return;
          await api.endAllSessions();
          signedOut(t("Every session is signed out. Sign in again."));
        }, { kind: "danger", name: "bx-log-out" }),
      ),
      section(
        t("API tokens"),
        t("Each token signs requests to /api from outside a browser. Revoke one the moment it may have leaked; a password reset from the console revokes them all."),
        tokensTable(tokens, reload),
        button(t("Create token"), async () => createToken(reload), { kind: "primary", name: "bx-key" }),
      ),
      section(
        t("Panel users"),
        t("Other people who sign in here, each with their own password and only the areas and domains you give them. They cannot manage accounts, tokens or users. A password reset from the console disables them all."),
        usersTable(users, reload),
        button(t("Add user"), async () => userDialog(null, reload), { kind: "primary", name: "bx-user-plus" }),
      ),
    );
  }
  const head = header(t("Account"), t("Your sign-in, two-factor authentication, passkeys, sessions, API tokens and other panel users. Theme, accent and language are under Settings."));
  root.append(head, body);
  await reload();
  return null;
}
