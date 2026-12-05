import type { AppPasswordScope, LoginChallenge, Passkey, RouterTrust, TwoFactorStatus, User } from "@hardy/api-client";
import { relativeTime } from "../format";

/** The "trust the router's address" switch's line: on, lapsed or off. */
export function routerTrustText(t: RouterTrust, when: (iso: string) => string): string {
  if (t.on) {
    return `On since ${t.since ? when(t.since) : "?"} for ${t.ip ?? "the router"}. Whatever the router forwards (port forwards, NAT reflection, tunnels) isn't asked for a code.`;
  }
  if (t.lapsed) {
    return `Lapsed: it was turned on for ${t.ip ?? "another router"}, and the router changed. Requests from the router count as outside.`;
  }
  return "Off: requests from the router's own address count as outside. Turn on only if devices at home reach HardlineOS through the router (for example a separate network behind it) and nothing from the internet does.";
}


/** What POST /auth/login answered: signed in, or a second step. */
export function isChallenge(x: User | LoginChallenge | undefined | null): x is LoginChallenge {
  return !!x && typeof (x as LoginChallenge).challenge === "string" && typeof (x as LoginChallenge).step === "string";
}

/** A code as typed: spaces and dashes dropped, lower case. */
export function cleanCode(code: string): string {
  return code.replace(/[\s-]/g, "").toLowerCase();
}

/** Whether a typed code can be sent: 6 digits, or a 16-character recovery code. */
export function codeReady(code: string): boolean {
  const c = cleanCode(code);
  return /^\d{6}$/.test(c) || /^[a-z0-9]{16}$/.test(c);
}

/** Whether a typed code is a 6-digit authenticator code (only those). */
export function totpReady(code: string): boolean {
  return /^\d{6}$/.test(cleanCode(code));
}

/** Whether a typed setup code has the shape of one. */
export function setupCodeReady(code: string): boolean {
  return /^[a-z0-9]{16}$/.test(cleanCode(code));
}

/** The administrator's grace period, in words ("3 days left", "ends today"). */
export function graceText(st: TwoFactorStatus | undefined, now: Date = new Date()): string | null {
  if (!st || st.enabled || st.active || !st.required || !st.graceUntil) return null;
  const ms = new Date(st.graceUntil).getTime() - now.getTime();
  if (ms <= 0) return "Two-factor sign-in is required now";
  const days = Math.floor(ms / 86_400_000);
  if (days === 0) return "Set up two-factor sign-in today";
  return `Set up two-factor sign-in within ${days} day${days === 1 ? "" : "s"}`;
}

export const SCOPE_LABELS: Record<AppPasswordScope, string> = {
  files: "Files (WebDAV)",
  sftp: "Shared folders (SFTP)",
  mail: "Mail (IMAP and SMTP)",
  calendars: "Calendars and contacts",
};

/** One line describing a person's two-factor state for the users list. */
export function twoFactorLabel(st: TwoFactorStatus | undefined): { text: string; tone: "good" | "warn" | "bad" | "neutral" } {
  if (!st) return { text: "Unknown", tone: "neutral" };
  if (st.enabled || st.active) {
    if (st.locked) return { text: "2FA codes from outside off (wrong codes)", tone: "bad" };
    const pk = st.passkeys > 0 ? ` · ${st.passkeys} passkey${st.passkeys === 1 ? "" : "s"}` : "";
    if (st.recoveryCodesLeft <= 2) return { text: `2FA on${pk} · ${st.recoveryCodesLeft} recovery codes left`, tone: "warn" };
    return { text: `2FA on${pk}`, tone: "good" };
  }
  if (st.mustEnroll) return { text: "2FA required now", tone: "bad" };
  if (st.required && st.graceUntil) return { text: `2FA due ${new Date(st.graceUntil).toLocaleDateString()}`, tone: "warn" };
  if (st.required) return { text: "2FA required at next sign-in", tone: "warn" };
  return { text: "2FA off", tone: "neutral" };
}

/** Recovery codes as a text file to save. */
export function recoveryCodesText(codes: string[], who: string, host: string): string {
  return [
    `HardlineOS recovery codes for ${who}${host ? ` on ${host}` : ""}`,
    "Each code signs you in once if you lose your authenticator app or passkey.",
    "",
    ...codes.map((c, i) => `${String(i + 1).padStart(2, " ")}. ${c}`),
    "",
  ].join("\n");
}

/** What kind of passkey it is, as far as the server can tell. */
export function passkeyKind(p: Pick<Passkey, "synced" | "transports">): string {
  if (p.synced) return "Synced passkey";
  if (p.transports.some((t) => t === "usb" || t === "nfc" || t === "ble")) return "Security key";
  return "Passkey on a device";
}

/**
 * Where a passkey works (decisions 550-559): on every server of the
 * cluster (shared under the cluster's base domain) or on this server only,
 * and why. `label` is the badge, `why` the line under it.
 */
export function passkeyScopeText(p: Pick<Passkey, "scope" | "scopeReason" | "rpId">): { label: string; why: string; cluster: boolean } {
  if (p.scope === "cluster" && p.scopeReason === "dormant") {
    return {
      label: "Paused on this server",
      why: "This server can't confirm it with the cluster right now, so it doesn't sign in here; it still counts as your second factor. Use another way to sign in here meanwhile.",
      cluster: true,
    };
  }
  if (p.scope === "cluster") {
    return { label: "Works on all cluster servers", why: `Shared with every server of the cluster under ${p.rpId}.`, cluster: true };
  }
  const label = "This server only";
  switch (p.scopeReason) {
    case "local_account":
      return { label, why: "Local accounts belong to one server, so their passkeys do too.", cluster: false };
    case "no_cluster":
      return { label, why: "This server isn't in a cluster.", cluster: false };
    case "not_shared":
      return { label, why: "The cluster doesn't share passkeys (Cluster › Servers › Passkeys).", cluster: false };
    case "other_base":
      return { label, why: "This server's base domain isn't the one the cluster shares passkeys under.", cluster: false };
    case "old_base":
      return { label, why: `Made for ${p.rpId}, which isn't the base domain any more: it doesn't work.`, cluster: false };
    case "anchor_unknown":
      return { label, why: "Sign in with your password once so this server knows your domain account; then it's shared.", cluster: false };
    case "pending":
      return { label, why: "Being shared with the other servers now.", cluster: false };
    default:
      return { label, why: "", cluster: false };
  }
}

/** "used 3 days ago from 203.0.113.9" or "never used". */
export function passkeyUsedText(p: Pick<Passkey, "lastUsedAt" | "lastUsedIp">, rel: (s: string) => string = relativeTime): string {
  if (!p.lastUsedAt) return "never used";
  return `used ${rel(p.lastUsedAt)}${p.lastUsedIp ? ` from ${p.lastUsedIp}` : ""}`;
}

/** The second step's wording for the factors an account has. */
export function secondStepText(ch: Pick<LoginChallenge, "factors" | "passkey">): { heading: string; lead: string; codeLabel: string; codeHint: string } {
  const factors = ch.factors ?? [];
  const totp = factors.includes("totp");
  if (ch.passkey && totp) {
    return {
      heading: "Confirm it's you",
      lead: "Use your passkey, or enter the 6-digit code from your authenticator app.",
      codeLabel: "Code",
      codeHint: "Lost your phone? Enter one of your recovery codes instead.",
    };
  }
  if (ch.passkey) {
    return { heading: "Use your passkey", lead: "Confirm with your passkey to sign in.", codeLabel: "Recovery code", codeHint: "Lost your passkey? Enter one of your recovery codes." };
  }
  if (!totp && factors.includes("passkey")) {
    return { heading: "Enter a recovery code", lead: "Your passkeys don't work at this address.", codeLabel: "Recovery code", codeHint: "Or sign in where your passkeys work." };
  }
  return {
    heading: "Enter your code",
    lead: "Open your authenticator app and enter the 6-digit code for HardlineOS.",
    codeLabel: "Code",
    codeHint: "Lost your phone? Enter one of your recovery codes instead.",
  };
}
