import { t } from "./i18n.js";
export class ApiError extends Error {
  constructor(status, message, payload) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

async function request(method, path, { json, body, headers } = {}) {
  const options = { method, headers: { "X-Ditch-Panel": "1", ...headers } };
  if (json !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(json);
  } else if (body !== undefined) {
    options.body = body;
  }

  let response;
  try {
    response = await fetch(`/api/${path}`, options);
  } catch {
    throw new ApiError(0, t("The panel did not respond. Check that it is still running."));
  }

  const payload = await response.json().catch(() => null);
  if (response.ok) return payload;

  if (response.status === 401 && !path.startsWith("login")) {
    window.dispatchEvent(new CustomEvent("signed-out"));
  }
  throw new ApiError(
    response.status,
    payload?.error ?? t("The panel answered {status}.", { status: response.status }),
    payload,
  );
}

const segment = encodeURIComponent;

export const api = {
  session: () => request("GET", "session"),
  login: (username, password, code, passkey) =>
    request("POST", "login", { json: { username, password, code: code || undefined, passkey } }),
  passkeySignInOptions: () => request("POST", "login/passkey/options", { json: {} }),
  loginWithPasskey: (assertion) => request("POST", "login/passkey", { json: assertion }),
  passkeyCreationOptions: (password) => request("POST", "account/passkeys/options", { json: { password } }),
  registerPasskey: (registration) => request("POST", "account/passkeys", { json: registration }),
  removePasskey: (id, password) => request("POST", `account/passkeys/${segment(id)}/remove`, { json: { password } }),
  regenerateRecoveryCodes: (password, code) =>
    request("POST", "account/totp/recovery-codes", { json: { password, code } }),
  logout: () => request("POST", "logout"),
  changePassword: (current, next, endPasskeys, endTokens) =>
    request("POST", "password", {
      json: { current, new: next, end_passkeys: endPasskeys, end_tokens: endTokens },
    }),
  account: () => request("GET", "account"),
  changeUsername: (username, password) =>
    request("PUT", "account/username", { json: { username, password } }),
  saveAppearance: (appearance) => request("PUT", "account/appearance", { json: appearance }),
  apiTokens: () => request("GET", "account/tokens"),
  createApiToken: (token) => request("POST", "account/tokens", { json: token }),
  changeApiToken: (id, token) => request("PUT", `account/tokens/${segment(id)}`, { json: token }),
  revokeApiToken: (id) => request("DELETE", `account/tokens/${segment(id)}`),
  panelUsers: () => request("GET", "account/users"),
  createPanelUser: (user) => request("POST", "account/users", { json: user }),
  changePanelUser: (id, user) => request("PUT", `account/users/${segment(id)}`, { json: user }),
  deletePanelUser: (id) => request("DELETE", `account/users/${segment(id)}`),
  changeOwnPassword: (current, next) => request("POST", "password", { json: { current, new: next } }),
  totpSetup: (password) => request("POST", "account/totp/setup", { json: { password } }),
  totpEnable: (code) => request("POST", "account/totp/enable", { json: { code } }),
  totpDisable: (password, code) =>
    request("POST", "account/totp/disable", { json: { password, code } }),

  overview: (hours, domain) =>
    request("GET", `overview?${new URLSearchParams(domain ? { hours, domain } : { hours })}`),
  analytics: (hours, domain) =>
    request("GET", `analytics?${new URLSearchParams(domain ? { hours, domain } : { hours })}`),
  trafficByDomain: () => request("GET", "traffic/domains"),
  logs: (filters) => request("GET", `logs?${new URLSearchParams(filters)}`),

  domains: () => request("GET", "domains"),
  domain: (name) => request("GET", `domains/${segment(name)}`),
  createDomain: (domain, certificate) =>
    request("POST", "domains", { json: certificate ? { domain, certificate } : { domain } }),
  updateDomain: (name, domain, revision, ignoreRuleTests = false) =>
    request("PUT", `domains/${segment(name)}`, { json: { domain, revision, ignore_rule_tests: ignoreRuleTests } }),
  previewDomain: (name, domain, revision) =>
    request("POST", `domains/${segment(name)}/preview`, { json: { domain, revision } }),
  ruleTests: () => request("GET", "rules/tests"),
  saveRuleTests: (name, tests) => request("PUT", `rules/tests/${segment(name)}`, { json: tests }),
  trafficSample: () => request("GET", "rules/sample"),
  saveTrafficSample: (settings) => request("PUT", "rules/sample", { json: settings }),
  deleteDomain: (name) => request("DELETE", `domains/${segment(name)}`),
  purgeCache: (name, target) =>
    request("POST", `domains/${segment(name)}/purge`, target ? { json: target } : {}),
  cacheEntries: (name, search) =>
    request("GET", `domains/${segment(name)}/cache${search ? `?${new URLSearchParams({ search })}` : ""}`),
  domainConnections: (name, filter) =>
    request("GET", `domains/${segment(name)}/connections${filter ? `?${new URLSearchParams({ filter })}` : ""}`),
  testCacheRule: (name, test) =>
    request("POST", `domains/${segment(name)}/cache/test`, { json: test }),
  defense: () => request("GET", "defense"),
  actOnDefense: (command) => request("POST", "defense/upstream", { json: command }),
  saveDefense: (settings) => request("PUT", "defense/settings", { json: settings }),
  underAttack: () => request("GET", "under-attack"),
  switchUnderAttack: (switchReq) => request("POST", "under-attack", { json: switchReq }),
  switchDomainUnderAttack: (name, switchReq) =>
    request("POST", `domains/${segment(name)}/under-attack`, { json: switchReq }),
  saveUnderAttackSettings: (settings) =>
    request("PUT", "under-attack/settings", { json: settings }),
  uploadCertificate: (name, certificate_pem, private_key_pem) =>
    request("PUT", `domains/${segment(name)}/certificate`, {
      json: { certificate_pem, private_key_pem },
    }),

  settings: () => request("GET", "settings"),
  updateTelemetry: (settings) => request("PUT", "settings/telemetry", { json: settings }),
  updatePresets: (presets) => request("PUT", "settings/xdp", { json: presets }),

  ipSets: () => request("GET", "ipsets"),
  agents: () => request("GET", "agents"),
  saveAgentSources: (settings) => request("PUT", "agents/sources", { json: settings }),
  testAgent: (userAgent) => request("POST", "agents/test", { json: { user_agent: userAgent } }),
  uploadAgentSet: (category, file, content, options = {}) => {
    const query = new URLSearchParams(Object.entries(options).filter(([, value]) => value !== "" && value !== undefined && value !== null));
    return request("PUT", `agents/${segment(category)}/${segment(file)}?${query}`, { body: content });
  },
  deleteAgentSet: (category, file) => request("DELETE", `agents/${segment(category)}/${segment(file)}`),
  feeds: () => request("GET", "feeds"),
  saveFeeds: (body) => request("PUT", "feeds", { json: body }),
  updateFeed: (name) => request("POST", `feeds/${segment(name)}/update`),
  schedulePreview: (schedule, of = "feed") => request("POST", "feeds/schedule-preview", { json: { schedule, of } }),
  applyHeldFeed: (name) => request("POST", `feeds/${segment(name)}/apply-held`),
  feedHistory: (name, node) =>
    request("GET", `feeds/${segment(name)}/history${node ? `?node=${encodeURIComponent(node)}` : ""}`),
  countries: () => request("GET", "countries"),
  saveCountries: (settings) => request("PUT", "countries", { json: settings }),
  updateCountries: (codes) =>
    request("POST", "countries/update", codes?.length ? { json: { codes } } : {}),
  importCountries: (query, content) =>
    request("POST", `countries/import?${new URLSearchParams(query)}`, { body: content }),
  applyHeldCountry: (iso) => request("POST", `countries/${segment(iso)}/apply-held`),
  countryHistory: (iso) => request("GET", `countries/${segment(iso)}/history`),
  uploadIpSet: (category, file, content, xdp, format = "") =>
    request("PUT", `ipsets/${category}/${segment(file)}?xdp=${xdp}${format ? `&format=${encodeURIComponent(format)}` : ""}`, { body: content }),
  deleteIpSet: (category, file) => request("DELETE", `ipsets/${category}/${segment(file)}`),
  setIpSetXdp: (category, file, action) =>
    request("PUT", `ipsets/${category}/${segment(file)}/xdp`, { json: { action } }),
  threats: (limit = 1000) => request("GET", `threats?limit=${limit}`),
  promoteThreats: (selection) => request("POST", "threats/promote", { json: selection }),
  forgetThreats: (selection) => request("POST", "threats/forget", { json: selection }),
  saveAdaptive: (settings) => request("PUT", "settings/adaptive", { json: settings }),
  saveScanProtection: (settings) => request("PUT", "settings/scan", { json: settings }),
  savePages: (pages) => request("PUT", "settings/pages", { json: pages }),
  saveThreatSettings: (settings) => request("PUT", "settings/threats", { json: settings }),
  asns: () => request("GET", "asns"),
  saveAsns: (settings) => request("PUT", "asns", { json: settings }),
  addAsn: (number, group) => request("POST", "asns", { json: { number, group } }),
  updateAsns: (numbers) =>
    request("POST", "asns/update", numbers?.length ? { json: { numbers } } : {}),
  applyHeldAsn: (name) => request("POST", `asns/${segment(name)}/apply-held`),
  asnHistory: (name) => request("GET", `asns/${segment(name)}/history`),
  lookupAsn: (ip) => request("GET", `asns/lookup?ip=${encodeURIComponent(ip)}`),

  template: (name) => request("GET", `templates/${name}`),
  saveTemplate: (name, html) => request("PUT", `templates/${name}`, { body: html }),

  bans: () => request("GET", "bans"),
  unban: (ip) => request("DELETE", `bans/${segment(ip)}`),
  flushPreset: (preset) => request("DELETE", `presets/${preset}`),
  manualBans: () => request("GET", "bans/manual"),
  addBan: (ban) => request("POST", "bans", { json: ban }),
  changeBan: (target, change) => request("PATCH", `bans/${segment(target)}`, { json: change }),
  removeBan: (target) => request("DELETE", `bans/${segment(target)}`),

  xdp: () => request("GET", "xdp"),
  updateLimits: (limits) => request("PUT", "xdp/limits", { json: { limits } }),
  updateNodeLimits: (node, limits) =>
    request("PUT", "xdp/node-limits", { json: { node, limits } }),
  updateSynProxy: (synproxy) => request("PUT", "xdp/synproxy", { json: synproxy }),
  updateQuicXdp: (quic) => request("PUT", "xdp/quic", { json: quic }),
  updateTrustedNetworks: (networks) => request("PUT", "xdp/trusted", { json: { trusted_networks: networks } }),
  drops: (hours) => request("GET", `xdp/drops?hours=${hours}`),
  firewall: () => request("GET", "xdp/firewall"),
  captures: () => request("GET", "xdp/captures"),
  signatures: () => request("GET", "signatures"),
  testRules: (query) => request("POST", "rules/test", { json: query }),
  importOpenApi: (domain, document) => request("POST", `domains/${segment(domain)}/api/openapi`, { json: document }),
  createApiKey: (domain, name) => request("POST", `domains/${segment(domain)}/api/keys`, { json: { name } }),
  enforceSignature: (domain, id) => request("POST", `signatures/${segment(domain)}/${segment(id)}/enforce`),
  removeSignature: (domain, id) => request("DELETE", `signatures/${segment(domain)}/${segment(id)}`),
  startCapture: (capture) => request("POST", "xdp/captures", { json: capture }),
  deleteCapture: (name) => request("DELETE", `xdp/captures/${segment(name)}`),
  updateFirewall: (firewall, confirmNoListener = false) =>
    request("PUT", "xdp/firewall", { json: { firewall, confirm_no_listener: confirmNoListener } }),
  confirmFirewall: () => request("POST", "xdp/firewall/confirm"),
  streams: () => request("GET", "streams"),
  updateStreams: (streams) => request("PUT", "streams", { json: { streams } }),
  shield: () => request("GET", "xdp/shield"),
  updateShield: (change) => request("PUT", "xdp/shield", { json: change }),
  dropPacketSignature: (id) => request("POST", `xdp/signatures/${encodeURIComponent(id)}/drop`),
  observePacketSignature: (id) => request("POST", `xdp/signatures/${encodeURIComponent(id)}/observe`),
  removePacketSignature: (id) => request("DELETE", `xdp/signatures/${encodeURIComponent(id)}`),
  updateProtocols: (protocols) => request("PUT", "xdp/protocols", { json: { protocols } }),

  upstreams: () => request("GET", "upstreams"),
  edgeCheck: (domain, preview) => request("POST", "edge/check", { json: { domain, preview } }),
  updateJa4: (fingerprints) => request("PUT", "settings/ja4", { json: { fingerprints } }),

  nodeSettings: () => request("GET", "settings/node"),
  cluster: () => request("GET", "cluster"),
  addClusterNode: (node) => request("POST", "cluster/nodes", { json: node }),
  updateClusterNode: (profile) => request("PUT", "cluster/nodes", { json: profile }),
  setLocalDomain: (domain, local) => request("PUT", "cluster/local-domains", { json: { domain, local } }),
  removeClusterNode: (node, disconnect = null) =>
    request("DELETE", `cluster/nodes?node=${encodeURIComponent(node)}${disconnect ? `&disconnect=${disconnect}` : ""}`),
  rotateClusterCa: (force) => request("POST", `cluster/rotate-ca${force ? "?force=1" : ""}`),
  clusterSyncNow: () => request("POST", "cluster/sync-now"),
  clusterSyncNode: (node) => request("POST", `cluster/sync-now?node=${encodeURIComponent(node)}`),
  checkClusterNode: (node) => request("POST", `cluster/nodes/check?node=${encodeURIComponent(node)}`),
  rotateClusterNodeKey: (node) => request("POST", `cluster/nodes/rotate-key?node=${encodeURIComponent(node)}`),
  syncState: () => request("GET", "cluster/sync"),
  promoteNode: (promoted) => request("POST", `cluster/sync/${promoted ? "promote" : "demote"}`),
  acceptHeldPush: (scopes) => request("POST", "cluster/sync/held", { json: { scopes } }),
  discardHeldPush: () => request("DELETE", "cluster/sync/held"),
  syncPreview: (node) => request("GET", `cluster/preview?node=${encodeURIComponent(node)}`),
  updateNodeSection: (section, body) => request("PUT", `settings/${section}`, { json: body }),
  rotateApiKey: () => request("POST", "settings/cluster/rotate-key"),
  tls: () => request("GET", "tls"),
  updateTlsPolicy: (name, policy) => request("PUT", `domains/${segment(name)}/tls`, { json: policy }),
  renewCertificate: (name) => request("POST", `domains/${segment(name)}/certificate/renew`),
  notifications: () => request("GET", "notifications"),
  updateNotifications: (update) => request("PUT", "notifications", { json: update }),
  testNotifications: (channel, name) => request("POST", "notifications/test", { json: { channel, name } }),
  metricsGuide: () => request("GET", "metrics/guide"),
  reports: () => request("GET", "reports"),
  report: (id) => request("GET", `reports/${segment(id)}`),
  deleteReport: (id) => request("DELETE", `reports/${segment(id)}`),
  saveReportSettings: (settings) => request("PUT", "reports/settings", { json: settings }),
  sessions: () => request("GET", "account/sessions"),
  endSession: (id) => request("DELETE", `account/sessions/${segment(id)}`),
  endAllSessions: () => request("POST", "account/sessions/end-all"),
  activity: (before) => request("GET", `activity?limit=100${before ? `&before=${before}` : ""}`),
  restorePoints: () => request("GET", "backup/points"),
  domainRestore: (name, action, { body, point } = {}) =>
    request("POST", `domains/${segment(name)}/restore/${action}${point ? `?point=${segment(point)}` : ""}`, point ? {} : { body }),
  createRestorePoint: () => request("POST", "backup/points"),
  deleteRestorePoint: (name) => request("DELETE", `backup/points/${segment(name)}`),
  previewRestorePoint: (name, keepNode) =>
    request("POST", `backup/points/${segment(name)}/preview?keep_node=${keepNode}`),
  applyRestorePoint: (name, keepNode) =>
    request("POST", `backup/points/${segment(name)}/apply?keep_node=${keepNode}`),
  saveBackupSchedule: (schedule) => request("PUT", "backup/schedule", { json: schedule }),
  previewImport: (body, keepNode) =>
    request("POST", `backup/preview?keep_node=${keepNode}`, { body }),
  applyImport: (body, keepNode) => request("POST", `backup/apply?keep_node=${keepNode}`, { body }),
};
