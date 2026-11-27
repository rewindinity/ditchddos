import { header } from "../../ui.js";
import { logViewer } from "../logs.js";
import { t } from "../../i18n.js";

export async function render(root, { domain: name }) {
  const viewer = logViewer({ domain: name });
  root.append(
    header(t("Logs"), t("Requests to {name}, newest first. Open one to allow or block its address, network, country or path in one step.", { name })),
    viewer.node,
  );
  await viewer.start();
  return null;
}
