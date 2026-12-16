import type { SignupSettingsView } from "@hardy/api-client";

/** What an approval gives, in the settings card. */
export function approvalSummary(v: SignupSettingsView): string[] {
  const out: string[] = [];
  out.push(v.domain ? `Approved people get a domain account (${v.netbios}).` : "Approved people get a local HardlineOS account (set up the domain for groups, home folders and mail).");
  if (v.domain) {
    out.push(v.homes ? `No home folder: ${v.homes}.` : "A home folder (Notes keeps its notes there), with the size you choose.");
    out.push(v.mail ? `No mailbox: ${v.mail}.` : "A mailbox on the family mail domain.");
  }
  out.push("Photos and Office, when they're installed and limited to chosen people.");
  out.push(v.domain ? "Two-factor sign-in, set up at their first sign-in; the domain account stays off until then." : "Two-factor sign-in, set up at their first sign-in.");
  out.push(
    v.email
      ? `People aren't e-mailed the decision: ${v.email}.`
      : "People who left an address are e-mailed when approved; a rejection is e-mailed if you choose (off for requests from the internet).",
  );
  out.push(`At most ${v.maxPending} requests wait at once (${v.maxPendingPerAddr} per address); each expires after 30 days.`);
  return out;
}

/** A home folder size in GB as bytes: "" is the default (null), 0 none. */
export function parseQuotaGB(s: string): { bytes: number | null; error: string | null } {
  const t = s.trim();
  if (t === "") return { bytes: null, error: null };
  const n = Number(t);
  if (!Number.isFinite(n) || n < 0) return { bytes: null, error: "A number of GB, 0 for no limit" };
  if (n === 0) return { bytes: 0, error: null };
  const b = Math.round(n * 2 ** 30);
  if (b < 2 ** 20) return { bytes: null, error: "At least 1 MB" };
  if (b > 2 ** 50) return { bytes: null, error: "At most 1 PB" };
  return { bytes: b, error: null };
}

const STEP_LABELS: Record<string, string> = {
  account: "Account",
  groups: "Groups",
  home: "Home folder",
  mailbox: "Mailbox",
  apps: "Apps",
  twofactor: "Two-factor",
  email: "E-mail",
};

export function stepLabel(name: string): string {
  return STEP_LABELS[name] ?? name;
}

export function stepTone(status: string): "good" | "warn" | "bad" | "neutral" {
  switch (status) {
    case "ok":
      return "good";
    case "failed":
      return "bad";
    case "running":
      return "warn";
  }
  return "neutral";
}

const PRIVILEGED = new Set([
  "domain admins",
  "enterprise admins",
  "schema admins",
  "administrators",
  "account operators",
  "server operators",
  "backup operators",
  "print operators",
  "group policy creator owners",
  "cert publishers",
  "dnsadmins",
  "key admins",
  "enterprise key admins",
  "hardyos admins",
  "hardlineos admins",
  "domain controllers",
  "read-only domain controllers",
  "enterprise read-only domain controllers",
  "cloneable domain controllers",
]);

/** Groups with power over the domain or this server (hardyd checks by SID too and asks to confirm). */
export function isPrivilegedGroup(name: string): boolean {
  return PRIVILEGED.has(name.toLowerCase()) || /admin/i.test(name);
}
