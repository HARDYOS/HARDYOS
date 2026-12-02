/**
 * Passkeys in the browser (decisions 540-549): hardyd sends the publicKey
 * options as JSON with binary members in base64url; the browser wants
 * ArrayBuffers, and its answer goes back as JSON the same way.
 */

type Json = Record<string, unknown>;

export function b64urlToBuf(s: string): ArrayBuffer {
  const pad = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function bufToB64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes = ArrayBuffer.isView(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : new Uint8Array(buf);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeDescriptors(list: unknown): unknown {
  if (!Array.isArray(list)) return list;
  return list.map((c: Json) => ({ ...c, id: b64urlToBuf(String(c.id)) }));
}

/** Options for navigator.credentials.create from hardyd's JSON. */
export function decodeCreationOptions(o: Json): PublicKeyCredentialCreationOptions {
  const user = o.user as Json;
  return {
    ...o,
    challenge: b64urlToBuf(String(o.challenge)),
    user: { ...user, id: b64urlToBuf(String(user.id)) },
    excludeCredentials: decodeDescriptors(o.excludeCredentials),
  } as unknown as PublicKeyCredentialCreationOptions;
}

/** Options for navigator.credentials.get from hardyd's JSON. */
export function decodeRequestOptions(o: Json): PublicKeyCredentialRequestOptions {
  return {
    ...o,
    challenge: b64urlToBuf(String(o.challenge)),
    allowCredentials: decodeDescriptors(o.allowCredentials),
  } as unknown as PublicKeyCredentialRequestOptions;
}

interface CredentialLike {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  authenticatorAttachment?: string | null;
  getClientExtensionResults?: () => unknown;
  response: {
    clientDataJSON: ArrayBuffer;
    attestationObject?: ArrayBuffer;
    getTransports?: () => string[];
    authenticatorData?: ArrayBuffer;
    signature?: ArrayBuffer;
    userHandle?: ArrayBuffer | null;
  };
}

/** The browser's answer as the JSON hardyd reads. */
export function encodeCredential(c: CredentialLike): Json {
  const r = c.response;
  const response: Json = { clientDataJSON: bufToB64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = bufToB64url(r.attestationObject);
    response.transports = r.getTransports ? r.getTransports() : [];
  } else {
    if (r.authenticatorData) response.authenticatorData = bufToB64url(r.authenticatorData);
    if (r.signature) response.signature = bufToB64url(r.signature);
    if (r.userHandle) response.userHandle = bufToB64url(r.userHandle);
  }
  const out: Json = {
    id: c.id,
    rawId: bufToB64url(c.rawId),
    type: c.type,
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
    response,
  };
  if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
  return out;
}

/** Whether this browser can use passkeys at all (a secure context with WebAuthn). */
export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && window.isSecureContext === true && typeof window.PublicKeyCredential === "function" && !!navigator.credentials;
}

/** A person-readable reason for a failed browser ceremony. */
export function passkeyErrorText(e: unknown): string {
  const name = e instanceof Error || (e && typeof e === "object" && "name" in e) ? String((e as { name: unknown }).name) : "";
  switch (name) {
    case "NotAllowedError":
      return "The passkey request was cancelled or timed out. Try again.";
    case "InvalidStateError":
      return "This passkey is already registered.";
    case "SecurityError":
      return "Passkeys don't work at this address. Use your server's hostname (with its certificate).";
    case "NotSupportedError":
      return "This device doesn't have a passkey that works here.";
  }
  return e instanceof Error ? e.message : "The passkey didn't work. Try again.";
}

/** Asks the browser for a passkey answer (sign-in). */
export async function getPasskey(options: Json): Promise<Json> {
  const cred = (await navigator.credentials.get({ publicKey: decodeRequestOptions(options) })) as unknown as CredentialLike | null;
  if (!cred) throw Object.assign(new Error("No passkey was chosen."), { name: "NotAllowedError" });
  return encodeCredential(cred);
}

/** Asks the browser to make a passkey (registration). */
export async function createPasskey(options: Json): Promise<Json> {
  const cred = (await navigator.credentials.create({ publicKey: decodeCreationOptions(options) })) as unknown as CredentialLike | null;
  if (!cred) throw Object.assign(new Error("No passkey was made."), { name: "NotAllowedError" });
  return encodeCredential(cred);
}
