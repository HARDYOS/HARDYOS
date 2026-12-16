import type { SignupSettingsView } from "@hardy/api-client";
import { describe, expect, it } from "vitest";
import { approvalSummary, isPrivilegedGroup, parseQuotaGB, stepLabel, stepTone } from "./accountRequestRules";

const view: SignupSettingsView = {
  enabled: true,
  allowPublic: false,
  domain: true,
  netbios: "HOME",
  homes: "",
  defaultQuotaBytes: 50 * 2 ** 30,
  mail: "the mail server isn't installed",
  email: "",
  pending: 2,
  maxPending: 50,
  maxPendingPerAddr: 3,
};

describe("account requests", () => {
  it("says what an approval gives", () => {
    const s = approvalSummary(view).join("\n");
    expect(s).toContain("domain account (HOME)");
    expect(s).toContain("A home folder");
    expect(s).toContain("No mailbox: the mail server isn't installed.");
    expect(s).toContain("e-mailed when approved");
    expect(approvalSummary({ ...view, domain: false }).join("\n")).toContain("local HardlineOS account");
  });

  it("reads home folder sizes", () => {
    expect(parseQuotaGB("")).toEqual({ bytes: null, error: null });
    expect(parseQuotaGB("0")).toEqual({ bytes: 0, error: null });
    expect(parseQuotaGB("20").bytes).toBe(20 * 2 ** 30);
    expect(parseQuotaGB("-1").error).not.toBeNull();
    expect(parseQuotaGB("lots").error).not.toBeNull();
    expect(parseQuotaGB("0.0000001").error).toBe("At least 1 MB");
  });

  it("spots powerful groups", () => {
    expect(isPrivilegedGroup("Domain Admins")).toBe(true);
    expect(isPrivilegedGroup("Backup Operators")).toBe(true);
    expect(isPrivilegedGroup("Cloneable Domain Controllers")).toBe(true);
    expect(isPrivilegedGroup("Family")).toBe(false);
  });

  it("labels steps", () => {
    expect(stepLabel("home")).toBe("Home folder");
    expect(stepTone("failed")).toBe("bad");
    expect(stepTone("skipped")).toBe("neutral");
  });
});
