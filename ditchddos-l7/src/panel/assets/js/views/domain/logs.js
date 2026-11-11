import { header } from "../../ui.js";
import { logViewer } from "../logs.js";

export async function render(root, { domain: name }) {
  const viewer = logViewer({ domain: name });
  root.append(
    header("Logs", `Requests to ${name}, newest first. Open one to allow or block its address, network, country or path in one step.`),
    viewer.node,
  );
  await viewer.start();
  return null;
}
