import { describe, expect, it } from "vitest";
import { clusterPasskeysText } from "../apps/cluster/ClusterPasskeys";
import { removePasskeysText } from "../apps/control-panel/UserPasskeys";
import { passkeyKind, passkeyScopeText, passkeyUsedText, secondStepText } from "./twoFactorRules";
import { b64urlToBuf, bufToB64url, decodeCreationOptions, decodeRequestOptions, encodeCredential, passkeyErrorText } from "./webauthn";

const bytes = (...b: number[]) => new Uint8Array(b).buffer;

describe("webauthn encoding", () => {
  it("round-trips base64url without padding", () => {
    for (const s of ["", "AQ", "AQI", "AQID", "_-8", "3q2-7w"]) {
      expect(bufToB64url(b64urlToBuf(s))).toBe(s);
    }
    expect(bufToB64url(bytes(0xfb, 0xff))).toBe("-_8");
    expect(bufToB64url(new Uint8Array([9, 1, 2, 3]).subarray(1))).toBe("AQID");
  });

  it("decodes hardyd's options for the browser", () => {
    const c = decodeCreationOptions({
      challenge: "AQID",
      rp: { id: "home.example.net", name: "HardlineOS (nas)" },
      user: { id: "BAUG", name: "kid", displayName: "Kid" },
      excludeCredentials: [{ type: "public-key", id: "Bwg" }],
      attestation: "none",
    });
    expect(new Uint8Array(c.challenge as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
    expect(new Uint8Array(c.user.id as ArrayBuffer)).toEqual(new Uint8Array([4, 5, 6]));
    expect(new Uint8Array(c.excludeCredentials![0]!.id as ArrayBuffer)).toEqual(new Uint8Array([7, 8]));
    expect(c.rp.id).toBe("home.example.net");
    expect(c.attestation).toBe("none");
    const g = decodeRequestOptions({ challenge: "AQID", rpId: "home.example.net", userVerification: "required" });
    expect(g.allowCredentials).toBeUndefined();
    expect(g.userVerification).toBe("required");
  });

  it("encodes the browser's answers for hardyd", () => {
    const get = encodeCredential({
      id: "AQID",
      rawId: bytes(1, 2, 3),
      type: "public-key",
      authenticatorAttachment: "platform",
      getClientExtensionResults: () => ({}),
      response: { clientDataJSON: bytes(123), authenticatorData: bytes(1), signature: bytes(2), userHandle: bytes(3) },
    });
    expect(get).toEqual({
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: { clientDataJSON: "ew", authenticatorData: "AQ", signature: "Ag", userHandle: "Aw" },
    });
    const create = encodeCredential({
      id: "AQID",
      rawId: bytes(1, 2, 3),
      type: "public-key",
      response: { clientDataJSON: bytes(123), attestationObject: bytes(5), getTransports: () => ["usb"] },
    });
    expect(create.response).toEqual({ clientDataJSON: "ew", attestationObject: "BQ", transports: ["usb"] });
    expect("authenticatorAttachment" in create).toBe(false);
  });

  it("explains browser failures", () => {
    expect(passkeyErrorText(Object.assign(new Error("x"), { name: "NotAllowedError" }))).toMatch(/cancelled or timed out/);
    expect(passkeyErrorText({ name: "InvalidStateError" })).toMatch(/already registered/);
    expect(passkeyErrorText({ name: "SecurityError" })).toMatch(/hostname/);
  });
});

describe("passkey wording", () => {
  it("words the second step for the factors an account has", () => {
    expect(secondStepText({ factors: ["totp", "recovery"] }).heading).toBe("Enter your code");
    expect(secondStepText({ factors: ["totp", "passkey", "recovery"], passkey: { challenge: "x" } }).heading).toBe("Confirm it's you");
    const only = secondStepText({ factors: ["passkey", "recovery"], passkey: { challenge: "x" } });
    expect(only.heading).toBe("Use your passkey");
    expect(only.codeLabel).toBe("Recovery code");
    expect(secondStepText({ factors: ["passkey", "recovery"] }).heading).toBe("Enter a recovery code");
  });

  it("describes passkeys", () => {
    expect(passkeyKind({ synced: true, transports: ["internal"] })).toBe("Synced passkey");
    expect(passkeyKind({ synced: false, transports: ["usb", "nfc"] })).toBe("Security key");
    expect(passkeyKind({ synced: false, transports: [] })).toBe("Passkey on a device");
    expect(passkeyUsedText({ lastUsedAt: null, lastUsedIp: "" })).toBe("never used");
    expect(passkeyUsedText({ lastUsedAt: "2026-11-30T00:00:00Z", lastUsedIp: "203.0.113.9" }, () => "yesterday")).toBe("used yesterday from 203.0.113.9");
  });

  it("says where a passkey works in a cluster", () => {
    const shared = passkeyScopeText({ scope: "cluster", rpId: "home.example.net" });
    expect(shared).toEqual({ label: "Works on all cluster servers", why: "Shared with every server of the cluster under home.example.net.", cluster: true });
    const local = (scopeReason: Parameters<typeof passkeyScopeText>[0]["scopeReason"]) => passkeyScopeText({ scope: "server", scopeReason, rpId: "old.example.net" });
    expect(local("local_account")).toMatchObject({ label: "This server only", cluster: false, why: expect.stringMatching(/^Local accounts belong to one server/) });
    expect(local("not_shared").why).toMatch(/doesn't share passkeys/);
    expect(local("other_base").why).toMatch(/isn't the one the cluster shares/);
    expect(local("old_base").why).toBe("Made for old.example.net, which isn't the base domain any more: it doesn't work.");
    expect(local("anchor_unknown").why).toMatch(/password once/);
    expect(local("pending").why).toMatch(/Being shared/);
    expect(local("no_cluster").why).toBe("This server isn't in a cluster.");
    expect(local(undefined)).toEqual({ label: "This server only", why: "", cluster: false });
    // A shared passkey this server can't confirm now (decision 560).
    const paused = passkeyScopeText({ scope: "cluster", scopeReason: "dormant", rpId: "home.example.net" });
    expect(paused).toMatchObject({ label: "Paused on this server", cluster: true, why: expect.stringMatching(/still counts as your second factor/) });
  });

  it("describes the cluster's passkey sharing", () => {
    const v = { base: "home.example.net", ownBase: "home.example.net", taking: true, quorate: true, passkeys: 3, accounts: 2 };
    expect(clusterPasskeysText({ ...v, base: "" })).toMatch(/^Passkeys are each server's own/);
    expect(clusterPasskeysText(v)).toBe("Domain accounts' passkeys are shared under home.example.net: 3 passkeys of 2 accounts.");
    expect(clusterPasskeysText({ ...v, taking: false, ownBase: "other.example.net" })).toMatch(/base domain is other\.example\.net, so its passkeys stay its own/);
    expect(clusterPasskeysText({ ...v, taking: false, ownBase: "" })).toMatch(/no base domain/);
    expect(clusterPasskeysText({ ...v, quorate: false })).toMatch(/can't reach the cluster/);
  });

  it("says what an administrator's removal does", () => {
    expect(removePasskeysText({ username: "kid", role: "user", twoFactor: undefined }, { id: 1, name: "Phone" } as never, 2, true)).toMatch(
      /^This removes the passkey “Phone” of kid from every server of the cluster and signs them out/,
    );
    const kid = { username: "kid", role: "user" as const, twoFactor: undefined };
    const pk = { id: 1, name: "Phone" } as never;
    expect(removePasskeysText(kid, pk, 2)).toMatch(/^This removes the passkey “Phone” of kid and signs them out everywhere/);
    expect(removePasskeysText(kid, "all", 2)).toMatch(/two-factor sign-in turns off/);
    expect(removePasskeysText({ ...kid, role: "admin" }, "all", 1)).toMatch(/must set one up at their next sign-in/);
  });
});
