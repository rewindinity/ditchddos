import { api } from "./api.js";

// The names given to cluster nodes on the Clusters page, by URL, so that views show "backup-de"
// where an answer names a node by its address. Views keep the URL for calls.
let names = new Map();

export async function loadNodeNames() {
  try {
    const overview = await api.cluster();
    names = new Map(overview.nodes.filter((node) => node.name).map((node) => [node.url, node.name]));
  } catch {
    names = new Map();
  }
}

export const nodeName = (url) => names.get(url) ?? url;
