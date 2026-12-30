import { ApiError, api } from "./api.js";
import { clear, el, icon } from "./dom.js";
import { getPasskey, passkeyError, passkeysAvailable } from "./passkey.js";
import { language, LANGUAGES, t, tn } from "./i18n.js";
import { adopt, keepInBrowser, choose, chooseLanguage, current, THEMES } from "./theme.js";
import { openSearch } from "./search.js";
import { confirmDialog, expertView, failure, field, input, pill, segmented, select, viewSwitch } from "./ui.js";
import * as account from "./views/account.js";
import * as activity from "./views/activity.js";
import * as analytics from "./views/analytics.js";
import * as backup from "./views/backup.js";
import * as certificates from "./views/certificates.js";
import * as clusters from "./views/clusters.js";
import * as defense from "./views/defense.js";
import * as domainAccess from "./views/domain/access.js";
import * as domainCache from "./views/domain/cache.js";
import * as domainChallenge from "./views/domain/challenge.js";
import * as domainConnections from "./views/domain/connections.js";
import * as domainApi from "./views/domain/api.js";
import { domainHref } from "./views/domain/common.js";
import * as domainEdge from "./views/domain/edge.js";
import * as domainEndpoint from "./views/domain/endpoint.js";
import * as domainLogs from "./views/domain/logs.js";
import * as domainOverview from "./views/domain/overview.js";
import * as domainSettings from "./views/domain/settings.js";
import * as domainSsl from "./views/domain/ssl.js";
import * as domainWaf from "./views/domain/waf.js";
import * as domains from "./views/domains.js";
import * as firewall from "./views/firewall.js";
import * as ipsets from "./views/ipsets.js";
import * as notifications from "./views/notifications.js";
import * as overview from "./views/overview.js";
import * as reports from "./views/reports.js";
import * as settings from "./views/settings.js";
import * as streams from "./views/streams.js";
import * as threats from "./views/threats.js";
import { isActive } from "./views/underattack.js";
import * as ruletest from "./views/ruletest.js";
import { loadNodeNames } from "./nodes.js";

const BADGE_REFRESH_MS = 30_000;

// [route, label, icon, module]. The simple view keeps the pages of MORE in a folded group of their
// own; the expert view shows every group in full.
const GLOBAL_NAV = [
  [null, [
    ["overview", t("Overview"), "bx-grid-alt", overview],
    ["domains", t("Domains"), "bx-globe", domains],
  ]],
  [t("Security"), [
    ["bans", t("Blocked addresses"), "bx-block", firewall],
    ["xdp", t("Network firewall"), "bx-chip", firewall],
    ["defense", t("Attack response"), "bx-shield-alt-2", defense],
    ["streams", t("TCP and UDP streams"), "bx-transfer", streams],
    ["ipsets", t("IP sets"), "bx-network-chart", ipsets],
    ["threats", t("Threat database"), "bx-shield-x", threats],
    ["check", t("Rule test"), "bx-test-tube", ruletest],
  ]],
  [t("Analytics"), [
    ["analytics", t("Analytics & logs"), "bx-line-chart", analytics],
    ["reports", t("DDoS reports"), "bx-target-lock", reports],
    ["activity", t("Activity"), "bx-history", activity],
  ]],
  [t("System"), [
    ["certificates", t("SSL certificates"), "bx-lock-alt", certificates],
    ["clusters", t("Clusters"), "bx-sitemap", clusters],
    ["notifications", t("Notifications"), "bx-bell", notifications],
    ["backup", t("Backup"), "bx-archive", backup],
    ["settings", t("Settings"), "bx-cog", settings],
  ]],
];

// Reached from the user menu in the top bar rather than the sidebar.
const GLOBAL_HIDDEN = [["account", t("Account"), "bx-user", account]];

const DOMAIN_NAV = [
  [null, [
    ["overview", t("Overview"), "bx-grid-alt", domainOverview],
  ]],
  [t("Security"), [
    ["waf", t("Security rules"), "bx-shield-quarter", domainWaf],
    ["challenge", t("Challenges"), "bx-key", domainChallenge],
    ["api", t("API protection"), "bx-code-curly", domainApi],
    ["access", t("Access gate"), "bx-id-card", domainAccess],
  ]],
  [t("Traffic"), [
    ["endpoint", t("Origin"), "bx-server", domainEndpoint],
    ["ssl", "SSL/TLS", "bx-lock-alt", domainSsl],
    ["cache", t("Caching"), "bx-layer", domainCache],
    ["edge", t("CORS & headers"), "bx-transfer-alt", domainEdge],
  ]],
  [t("Analytics"), [
    ["logs", t("Logs"), "bx-list-ul", domainLogs],
    ["connections", t("Connections"), "bx-network-chart", domainConnections],
  ]],
  [t("Domain"), [
    ["settings", t("Settings"), "bx-cog", domainSettings],
  ]],
];

const GLOBAL_MORE = new Set(["streams", "ipsets", "threats", "activity", "clusters"]);
const DOMAIN_MORE = new Set(["api", "access", "edge"]);

// Entries of the menu that open a tab of another page.
const NAV_TABS = { bans: "xdp/bans" };

// The API area each page reads; a panel user sees only the pages their permissions reach.
const GLOBAL_AREAS = {
  overview: "stats", domains: "domains", ipsets: "datasets", threats: "threats", xdp: "xdp", defense: "xdp", bans: "xdp",
  certificates: "certificates", check: "domains", analytics: "stats", reports: "reports",
  activity: "activity", notifications: "notifications", backup: "backup", settings: "settings",
  clusters: "system", streams: "settings",
};
const DOMAIN_AREAS = { ssl: "certificates", cache: "cache", logs: "stats", connections: "stats" };

function reaches(context, key) {
  const user = frame?.session.user;
  if (!user) return true;
  const area = context === "domain" ? DOMAIN_AREAS[key] ?? "domains" : GLOBAL_AREAS[key];
  // Pages that span every domain refuse someone limited to some of them.
  if (context === "global" && area && user.domains.length > 0 && key !== "domains") return false;
  return !area || Boolean(user.permissions[area]);
}

function reachable(nav, context) {
  return nav
    .map(([label, items]) => [label, items.filter(([key]) => reaches(context, key))])
    .filter(([, items]) => items.length > 0);
}

const flat = (nav) => nav.flatMap(([, items]) => items);
const GLOBAL_VIEWS = [...flat(GLOBAL_NAV), ...GLOBAL_HIDDEN];
const DOMAIN_VIEWS = flat(DOMAIN_NAV);

// Addresses from before the domain context existed still land where they meant.
const LEGACY = {
  waf: (name) => (name ? domainHref(name, "waf") : "#/domains"),
  challenge: (name) => (name ? domainHref(name, "challenge") : "#/domains"),
  edge: (name) => (name ? domainHref(name, "edge") : "#/domains"),
  domains: (name) => (name && name !== "new" ? domainHref(name) : null),
  firewall: () => "#/xdp",
  bans: () => "#/xdp/bans",
  logs: () => "#/analytics",
};

const app = document.getElementById("app");
let leaveView = null;
let unsaved = false;
let currentHash = "";
let frame = null;
let domainNames = [];
let lastDomain = null;
// Counts the views opened, so that one whose loading outlasts it knows it was left.
let opened = 0;
let hadSession = false;
let redrawThemes = null;

window.addEventListener("dirty", (event) => {
  unsaved = event.detail;
});

window.addEventListener("appearance-changed", () => redrawThemes?.());

// An address typed or cut off by hand may hold a `%` that starts no valid sequence.
function decoded(part) {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

function parseHash() {
  const [first = "", ...rest] = location.hash.replace(/^#\/?/, "").split("/");
  const parts = rest.map(decoded);
  if (first === "d" && parts[0]) {
    return { context: "domain", domain: parts[0], name: parts[1] || "overview", params: parts.slice(2) };
  }
  return { context: "global", name: first || "overview", params: parts };
}

function brandMark() {
  return el("img.brand-mark", { src: "/img/logo.svg", alt: "", width: 38, height: 23 });
}

function brand() {
  return el("a.brand", { href: "#/overview" }, brandMark(), el("span.brand-name", "DitchDDoS"));
}

function languagePicker({ save }) {
  if (LANGUAGES.length < 2) return null;
  const choice = select(
    language,
    LANGUAGES.map(({ code, name }) => [code, name]),
    (code) => chooseLanguage(code, { save }).catch((err) => {
      choice.value = language;
      failure(err);
    }),
    { "aria-label": t("Language"), title: t("Language") },
  );
  return el("label.language-picker", icon("bx-globe"), choice);
}

function showLogin(message) {
  leaveView?.();
  leaveView = null;
  opened += 1;
  frame = null;
  for (const dialog of document.querySelectorAll("dialog")) dialog.remove();
  const values = { username: "", password: "", code: "" };
  const error = el("p.form-error", { role: "alert", hidden: !message }, message ?? "");
  const user = input("", (value) => { values.username = value; }, {
    autocomplete: "username",
    autocapitalize: "none",
    spellcheck: "false",
    required: true,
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
  const codeField = field(t("Authenticator or recovery code"), code);
  codeField.hidden = true;
  const fail = (message) => {
    error.textContent = message;
    error.hidden = false;
  };
  const withPasskey = async (sign) => {
    error.hidden = true;
    try {
      const assertion = await getPasskey(await api.passkeySignInOptions());
      await sign(assertion);
      await signedIn();
    } catch (err) {
      fail(err instanceof ApiError ? err.message : passkeyError(err));
    }
  };
  const secondPasskey = el(
    "button.button.button-plain",
    {
      type: "button",
      hidden: true,
      onclick: () => withPasskey((assertion) => api.login(values.username, values.password, undefined, assertion)),
    },
    t("Use a passkey"),
  );
  const passkeyOnly = passkeysAvailable() && el(
    "button.button.button-plain",
    { type: "button", onclick: () => withPasskey((assertion) => api.loginWithPasskey(assertion)) },
    t("Sign in with a passkey"),
  );

  document.title = t("Sign in - DitchDDoS");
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
              await signedIn();
            } catch (err) {
              error.textContent = err.message;
              error.hidden = false;
              if (err.payload?.totp_required) {
                codeField.hidden = err.payload.totp === false;
                secondPasskey.hidden = !(err.payload.passkey && passkeysAvailable());
                if (passkeyOnly) passkeyOnly.hidden = true;
                code.value = "";
                values.code = "";
                if (!codeField.hidden) code.focus();
              } else {
                box.select();
              }
            }
          },
        },
        brand(),
        el("h1", t("Sign in")),
        field(t("Username"), user),
        field(t("Password"), box),
        codeField,
        error,
        el("button.button.button-primary", { type: "submit" }, t("Sign in")),
        secondPasskey,
        passkeyOnly,
      ),
      languagePicker({ save: false }),
    ),
  );
  user.focus();
}

function navLinks(nav, href, more) {
  const links = [];
  const draw = ([key, text, iconName]) => {
    const link = el(
      "a.nav-link",
      { href: href(key), "data-view": key, title: text, "aria-label": text },
      icon(iconName),
      el("span", text),
    );
    links.push(link);
    return link;
  };
  const group = (label, items) => el("div.nav-group", label && el("p.nav-label", label), items.map(draw));
  if (expertView()) return { groups: nav.map(([label, items]) => group(label, items)), links };

  const extra = flat(nav).filter(([key]) => more.has(key));
  const groups = nav
    .map(([label, items]) => [label, items.filter(([key]) => !more.has(key))])
    .filter(([, items]) => items.length > 0)
    .map(([label, items]) => group(label, items));
  if (extra.length > 0) {
    groups.push(el(
      "details.nav-group.nav-more",
      el("summary.nav-link", { title: t("More tools"), "aria-label": t("More tools") }, icon("bx-dots-horizontal-rounded"), el("span", t("More tools"))),
      extra.map(draw),
    ));
  }
  return { groups, links };
}

function sidebarFoot(frame) {
  return el(
    "div.sidebar-foot",
    el("div.view-switch", { title: t("Simple folds the settings most people never need. Nothing is turned off by it.") }, viewSwitch()),
    el("p", t("Node"), " ", el("strong", frame.session.node_id ?? "")),
  );
}

// The pages this user may open, for the search, around the domain that is open or the only one.
function searchScope() {
  const route = parseHash();
  const own = flat(reachable(DOMAIN_NAV, "domain")).map(([key, label, glyph]) => [key, label, glyph]);
  const global = [...flat(reachable(GLOBAL_NAV, "global")), ...GLOBAL_HIDDEN].map(([key, label, glyph]) => [key, label, glyph]);
  return {
    domain: route.context === "domain" ? route.domain : lastDomain ?? domainNames[0] ?? null,
    domains: domainNames,
    global,
    own,
  };
}

window.addEventListener("keydown", (event) => {
  if (!frame || document.querySelector("dialog[open]")) return;
  const typing = event.target instanceof Element && event.target.closest("input, textarea, select");
  if (((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") || (event.key === "/" && !typing)) {
    event.preventDefault();
    openSearch(searchScope());
  }
});

// What belongs to the person rather than to the page: the account, the look, the language, the way out.
function accountMenu(session) {
  const themes = el("div");
  const drawThemes = () => themes.replaceChildren(segmented(current().theme, THEMES, (theme) => {
    choose({ theme }).catch(failure);
  }, t("Theme")));
  drawThemes();
  redrawThemes = drawThemes;
  const name = session.user?.username ?? session.username ?? t("Account");
  const menu = el(
    "div.account-menu",
    { id: "account-menu", popover: "auto" },
    el("p.account-name", icon("bx-user-circle"), el("strong", name)),
    el("div.account-row", el("span.field-label", t("Theme")), themes),
    LANGUAGES.length > 1 && el("div.account-row", el("span.field-label", t("Language")), languagePicker({ save: true })),
    el(
      "div.account-links",
      el("a.nav-link", { href: "#/account", onclick: () => menu.hidePopover() }, icon("bx-user"), el("span", t("Account"))),
      el("button.nav-link", {
        type: "button",
        onclick: async () => {
          await api.logout().catch(() => {});
          // Nothing the pages kept in memory is left for whoever signs in next.
          unsaved = false;
          location.reload();
        },
      }, icon("bx-log-out"), el("span", t("Sign out"))),
    ),
  );
  const open = el(
    "button.button.button-quiet.account-button",
    { type: "button", popovertarget: "account-menu", title: t("Account"), "aria-label": `${t("Account")}: ${name}` },
    icon("bx-user-circle"),
    el("span", name),
  );
  return [open, menu];
}

function shell(session) {
  const sidebar = el("aside.sidebar", { id: "sidebar", "aria-label": t("Navigation") });
  const scrim = el("div.scrim", { onclick: () => setDrawer(false) });
  const crumbs = el("nav.crumbs", { "aria-label": t("Breadcrumb") });
  const content = el("main.content", { id: "content", tabindex: "-1" });
  const page = el("div.page");
  content.append(crumbs, page);
  const uaChip = el(
    "a.ua-chip",
    { href: "#/overview", hidden: true, title: t("Under Attack mode is on") },
    icon("bx-error"),
    el("span", t("Under Attack")),
  );
  const menuButton = el(
    "button.icon-button.menu-button",
    { type: "button", "aria-label": t("Open navigation"), "aria-controls": "sidebar", "aria-expanded": "false", onclick: () => setDrawer(true) },
    icon("bx-menu"),
  );
  const main = el(
    "div.main",
    el(
      "header.topbar",
      menuButton,
      el("a.brand.topbar-brand", { href: "#/overview", "aria-label": t("Overview") }, brandMark()),
      el(
        "button.search-button",
        { type: "button", "aria-label": t("Search the panel"), title: t("Search the panel"), onclick: () => openSearch(searchScope()) },
        icon("bx-search"),
        el("span", t("Search or jump to…")),
        el("kbd", "Ctrl K"),
      ),
      el("div.topbar-end", uaChip, accountMenu(session)),
    ),
    content,
  );
  const root = el("div.shell", sidebar, scrim, main);

  function setDrawer(open) {
    root.classList.toggle("nav-open", open);
    menuButton.setAttribute("aria-expanded", String(open));
    main.inert = open;
    if (open) sidebar.querySelector("a, button, select")?.focus();
  }

  root.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && root.classList.contains("nav-open")) {
      setDrawer(false);
      menuButton.focus();
    }
  });

  clear(app).append(root);
  return { root, sidebar, crumbs, page, uaChip, session, setDrawer, links: [], context: null, domain: null };
}

function closeButton(frame) {
  return el(
    "button.icon-button.sidebar-close",
    { type: "button", "aria-label": t("Close navigation"), onclick: () => frame.setDrawer(false) },
    icon("bx-x"),
  );
}

function drawGlobalSidebar(frame) {
  const { groups, links } = navLinks(reachable(GLOBAL_NAV, "global"), (key) => `#/${NAV_TABS[key] ?? key}`, GLOBAL_MORE);
  frame.sidebar.replaceChildren(
    el("div.sidebar-head", brand(), closeButton(frame)),
    el("nav.side-nav", groups),
    sidebarFoot(frame),
  );
  frame.links = links;
}

function drawDomainSidebar(frame, name) {
  const { groups, links } = navLinks(reachable(DOMAIN_NAV, "domain"), (key) => domainHref(name, key), DOMAIN_MORE);
  const names = domainNames.includes(name) ? domainNames : [name, ...domainNames];
  const switcher = select(name, names.map((entry) => [entry, entry]), (value) => {
    const view = parseHash().name;
    location.hash = domainHref(value, view);
  }, { "aria-label": t("Switch domain") });
  frame.domainState = el("div.context-state");
  frame.sidebar.replaceChildren(
    el("div.sidebar-head", brand(), closeButton(frame)),
    el(
      "div.context",
      el("a.context-back", { href: "#/domains" }, icon("bx-arrow-back"), t("All domains")),
      el("label.context-switch", el("span.screen-reader", t("Domain")), switcher),
      frame.domainState,
    ),
    el("nav.side-nav", groups),
    sidebarFoot(frame),
  );
  frame.links = links;
}

async function loadDomainNames() {
  try {
    domainNames = (await api.domains()).map(({ domain }) => domain.domain).sort();
  } catch {
    // The sidebar still works with the domain in the address.
  }
}

// The page's own heading names the page, so the trail holds only what is above it.
function drawCrumbs(frame, route, view) {
  frame.crumbs.hidden = route.context !== "domain";
  frame.crumbs.replaceChildren(...(route.context === "domain" ? [
    el("a", { href: "#/domains" }, t("Domains")),
    ...(view === "overview" ? [] : [icon("bx-chevron-right"), el("a.crumb-domain", { href: domainHref(route.domain) }, route.domain)]),
  ] : []));
}

let underAttack = null;

async function refreshUnderAttack() {
  if (!frame) return;
  try {
    underAttack = await api.underAttack();
  } catch {
    underAttack = null;
  }
  drawUnderAttack();
}

function drawUnderAttack() {
  if (!frame) return;
  const rows = underAttack?.domains ?? [];
  const active = rows.filter(isActive);
  frame.uaChip.hidden = active.length === 0;
  frame.uaChip.querySelector("span").textContent = active.length === 1
    ? t("Under Attack: {domain}", { domain: active[0].domain })
    : tn(active.length, "Under Attack: {n} domain", "Under Attack: {n} domains");
  frame.root.classList.toggle("under-attack", active.length > 0);
  if (frame.context === "domain" && frame.domainState) {
    const row = rows.find((entry) => entry.domain === frame.domain);
    const attacked = Boolean(row && isActive(row));
    frame.domainState.replaceChildren(
      attacked ? pill("bad", t("Under Attack")) : frame.paused ? pill("warn", t("Protection paused")) : "",
    );
  }
}

async function drawDomainState(frame, name) {
  try {
    const view = await api.domain(name);
    frame.paused = Boolean(view?.domain.waf?.paused);
  } catch {
    frame.paused = false;
  }
  drawUnderAttack();
}

window.addEventListener("under-attack-changed", refreshUnderAttack);
window.addEventListener("domains-changed", async () => {
  if (!frame) return;
  await loadDomainNames();
  if (frame.context === "domain") {
    const route = parseHash();
    drawDomainSidebar(frame, route.domain);
    markCurrent(frame, route.name);
    drawDomainState(frame, route.domain);
  }
});
window.addEventListener("view-changed", () => {
  if (!frame) return;
  const route = parseHash();
  if (frame.context === "domain") {
    drawDomainSidebar(frame, route.domain);
    drawUnderAttack();
  } else {
    drawGlobalSidebar(frame);
  }
  markCurrent(frame, route.name);
});
window.addEventListener("tab-changed", () => {
  if (frame) markCurrent(frame, parseHash().name);
});
// Automatic activations happen without anyone here, so the badge looks again on its own.
setInterval(() => {
  if (!document.hidden) refreshUnderAttack();
}, BADGE_REFRESH_MS);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) refreshUnderAttack();
});

function markCurrent(frame, name) {
  const { context, params } = parseHash();
  const tab = context === "global" && Object.entries(NAV_TABS).find(([, path]) => path === `${name}/${params[0]}`);
  const wanted = tab ? tab[0] : name;
  for (const link of frame.links) {
    if (link.dataset.view === wanted) {
      link.setAttribute("aria-current", "page");
      const folded = link.closest("details");
      if (folded) folded.open = true;
    } else {
      link.removeAttribute("aria-current");
    }
  }
}

async function route() {
  opened += 1;
  const generation = opened;
  let parsed = parseHash();
  const legacy = parsed.context === "global" ? LEGACY[parsed.name] : null;
  const redirect = legacy?.(parsed.params[0]);
  if (redirect) {
    history.replaceState(null, "", redirect);
    currentHash = location.hash;
    parsed = parseHash();
  }

  const views = (parsed.context === "domain" ? DOMAIN_VIEWS : GLOBAL_VIEWS)
    .filter(([key]) => reaches(parsed.context, key));
  const view = views.find(([key]) => key === parsed.name) ?? views[0];
  if (frame.session.user && view[0] !== parsed.name) {
    const href = parsed.context === "domain" ? domainHref(parsed.domain, view[0]) : `#/${view[0]}`;
    history.replaceState(null, "", href);
    currentHash = location.hash;
    parsed = parseHash();
  }

  leaveView?.();
  leaveView = null;
  frame.setDrawer(false);

  if (frame.context !== parsed.context || frame.domain !== parsed.domain) {
    if (parsed.context === "domain") {
      lastDomain = parsed.domain;
      if (domainNames.length === 0) await loadDomainNames();
      if (generation !== opened) return;
      drawDomainSidebar(frame, parsed.domain);
      drawDomainState(frame, parsed.domain);
    } else {
      drawGlobalSidebar(frame);
    }
    frame.context = parsed.context;
    frame.domain = parsed.domain;
    frame.root.dataset.context = parsed.context;
  }
  markCurrent(frame, view[0]);
  drawCrumbs(frame, parsed, view[0]);
  drawUnderAttack();

  // Each view gets its own element: one still loading when it is left writes into nothing shown.
  const page = el("div.page");
  frame.page.replaceWith(page);
  frame.page = page;
  document.title = parsed.context === "domain"
    ? `${view[1]} - ${parsed.domain} - DitchDDoS`
    : `${view[1]} - DitchDDoS`;
  const argument = parsed.context === "domain"
    ? { domain: parsed.domain, params: parsed.params }
    : parsed.params;
  try {
    const leave = (await view[3].render(page, argument)) ?? null;
    if (generation !== opened) {
      leave?.();
      return;
    }
    leaveView = leave;
  } catch (err) {
    if (generation !== opened) return;
    failure(err);
  }
  document.getElementById("content")?.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

async function onHashChange() {
  if (!frame || location.hash === currentHash) return;
  if (unsaved) {
    const leave = await confirmDialog({
      title: t("Discard unsaved changes?"),
      body: t("Your edits on this page have not been saved."),
      action: t("Discard changes"),
    });
    if (!leave) {
      history.replaceState(null, "", currentHash);
      return;
    }
    unsaved = false;
  }
  currentHash = location.hash;
  await route();
}

// After a session ended in this tab, the pages may still hold what the last person saw.
async function signedIn() {
  if (hadSession) location.reload();
  else await start();
}

async function start() {
  const session = await api.session();
  if (!session.signed_in) {
    showLogin();
    return;
  }
  hadSession = true;
  frame = shell(session);
  currentHash = location.hash;
  if (session.user) keepInBrowser();
  else api.account().then((info) => adopt(info.appearance)).catch(() => {});
  await Promise.all([loadDomainNames(), loadNodeNames()]);
  if (!frame) return;
  refreshUnderAttack();
  await route();
}

window.addEventListener("hashchange", onHashChange);
window.addEventListener("beforeunload", (event) => {
  if (unsaved) event.preventDefault();
});
window.addEventListener("signed-out", (event) => {
  unsaved = false;
  showLogin(event.detail ?? t("Your session ended. Sign in again."));
});

start().catch((err) => {
  clear(app).append(el("main.login", el("p.form-error", err.message)));
});
