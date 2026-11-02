import { el } from "../dom.js";
import { select } from "../ui.js";

export function domainPicker(domains, current, view) {
  return select(
    current,
    domains.map(({ domain }) => [domain.domain, domain.domain]),
    (value) => {
      location.hash = `#/${view}/${encodeURIComponent(value)}`;
    },
    { "aria-label": "Domain" },
  );
}

export function addDomainLink() {
  return el("a.button.button-primary", { href: "#/domains" }, "Go to domains");
}
