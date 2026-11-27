import { t } from "./i18n.js";
// WebAuthn speaks ArrayBuffers and the panel's API base64url, so every call converts both ways.
function toBytes(text) {
  const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "===".slice((base64.length + 3) % 4);
  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}

function toText(buffer) {
  let binary = "";
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const credentialList = (list = []) => list.map((credential) => ({ ...credential, id: toBytes(credential.id) }));

export function passkeysAvailable() {
  return window.isSecureContext && typeof window.PublicKeyCredential === "function";
}

export function passkeyError(err) {
  if (err?.name === "NotAllowedError") return t("The passkey prompt was closed or timed out.");
  if (err?.name === "InvalidStateError") return t("This authenticator already holds a passkey for the panel.");
  if (err?.name === "SecurityError") return t("The browser refused passkeys for this address. Open the panel by its host name over HTTPS.");
  return err?.message ?? String(err);
}

export async function createPasskey(options) {
  const credential = await navigator.credentials.create({
    publicKey: {
      ...options,
      challenge: toBytes(options.challenge),
      user: { ...options.user, id: toBytes(options.user.id) },
      excludeCredentials: credentialList(options.excludeCredentials),
    },
  });
  return {
    client_data: toText(credential.response.clientDataJSON),
    attestation_object: toText(credential.response.attestationObject),
  };
}

export async function getPasskey(options) {
  const credential = await navigator.credentials.get({
    publicKey: {
      ...options,
      challenge: toBytes(options.challenge),
      allowCredentials: credentialList(options.allowCredentials),
    },
  });
  return {
    id: toText(credential.rawId),
    client_data: toText(credential.response.clientDataJSON),
    authenticator_data: toText(credential.response.authenticatorData),
    signature: toText(credential.response.signature),
  };
}
