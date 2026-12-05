import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { queryClient } from "../api";
import { App } from "../App";
import { useWM } from "../wm/store";
import { PasskeyScope } from "./Passkeys";

type Handler = (req: Request) => { status?: number; body?: unknown } | undefined;

function mockServer(routes: Record<string, Handler>) {
  const sent: Record<string, unknown[]> = {};
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: Request) => {
      const url = new URL(input.url);
      const key = `${input.method} ${url.pathname.replace("/api/v1", "")}`;
      const text = await input.clone().text();
      (sent[key] ??= []).push(text ? JSON.parse(text) : null);
      const res = routes[key]?.(input) ?? { status: 404, body: { code: "not_found", message: key } };
      return new Response(res.body === undefined ? null : JSON.stringify(res.body), { status: res.status ?? 200, headers: { "Content-Type": "application/json" } });
    }),
  );
  return sent;
}

const kid = {
  id: 2, username: "kid", displayName: "Kid", email: "", role: "user", disabled: false, breakGlass: false, source: "local", principal: "kid", groups: [],
  createdAt: "2026-10-24T00:00:00Z", lastLoginAt: null,
  twoFactor: { enabled: false, passkeys: 0, active: false, enabledAt: null, recoveryCodesLeft: 0, required: false, graceUntil: null, locked: false, outsideFailures: 0, setupCodeExpires: null, mustEnroll: false },
};

const desktopRoutes: Record<string, Handler> = {
  "GET /system/info": () => ({ body: { hostname: "nas", os: "Debian", kernel: "6.12", version: "0.1.0", uptimeSecs: 1 } }),
  "GET /system/metrics": () => ({ body: { current: { time: "2026-10-24T00:00:00Z", cpuPercent: 1, memUsed: 1, memTotal: 2, arcBytes: 0, netRxBps: 0, netTxBps: 0, load1: 0, uptimeSecs: 1 }, history: [], cpus: 1 } }),
  "GET /storage/pools": () => ({ body: [] }),
  "GET /notifications": () => ({ body: [] }),
};

const buf = (...b: number[]) => new Uint8Array(b).buffer;
const assertion = {
  id: "AQID", rawId: buf(1, 2, 3), type: "public-key", authenticatorAttachment: "platform",
  getClientExtensionResults: () => ({}),
  response: { clientDataJSON: buf(123, 125), authenticatorData: buf(9), signature: buf(8), userHandle: buf(7) },
};
const created = {
  id: "BAUG", rawId: buf(4, 5, 6), type: "public-key", getClientExtensionResults: () => ({}),
  response: { clientDataJSON: buf(123, 125), attestationObject: buf(1, 1), getTransports: () => ["internal"] },
};

let credentials: { get: ReturnType<typeof vi.fn>; create: ReturnType<typeof vi.fn> };

beforeEach(() => {
  queryClient.clear();
  useWM.setState({ windows: [], focusedId: null, nextZ: 1 });
  credentials = { get: vi.fn(async () => assertion), create: vi.fn(async () => created) };
  Object.defineProperty(window, "isSecureContext", { value: true, configurable: true });
  Object.defineProperty(navigator, "credentials", { value: credentials, configurable: true });
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderApp() {
  return render(
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>,
  );
}

describe("passkeys", () => {
  it("uses a passkey as the second step after the password", async () => {
    let signedIn = false;
    const sent = mockServer({
      "GET /setup": () => ({ body: { needsAdmin: false } }),
      "GET /auth/me": () => (signedIn ? { body: kid } : { status: 401, body: { code: "unauthenticated", message: "x" } }),
      "POST /auth/login": () => ({
        status: 202,
        body: { challenge: "chal-9", step: "totp", expiresAt: "2026-12-01T00:10:00Z", factors: ["passkey", "recovery"], passkey: { challenge: "AQID", rpId: "home.example.net", allowCredentials: [{ type: "public-key", id: "AQID" }] } },
      }),
      "POST /auth/login/passkey": () => {
        signedIn = true;
        return { body: kid };
      },
      ...desktopRoutes,
    });
    renderApp();
    fireEvent.change(await screen.findByLabelText("Username"), { target: { value: "kid" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "kidpassword1" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Use your passkey" })).toBeTruthy();
    // Without an authenticator app the field takes a recovery code.
    expect(screen.getByLabelText("Recovery code")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Use a passkey" }));
    expect(await screen.findByRole("navigation", { name: "Dock" })).toBeTruthy();
    // The browser got the challenge as bytes, for this relying party.
    const opts = credentials.get.mock.calls[0]![0].publicKey;
    expect(new Uint8Array(opts.challenge)).toEqual(new Uint8Array([1, 2, 3]));
    expect(opts.rpId).toBe("home.example.net");
    expect(new Uint8Array(opts.allowCredentials[0].id)).toEqual(new Uint8Array([1, 2, 3]));
    // The challenge and the answer go back, never the password.
    const body = sent["POST /auth/login/passkey"]![0] as { challenge: string; credential: { rawId: string; response: Record<string, string> } };
    expect(body.challenge).toBe("chal-9");
    expect(body.credential.rawId).toBe("AQID");
    expect(body.credential.response.signature).toBe("CA");
    expect(JSON.stringify(body)).not.toContain("kidpassword1");
  });

  it("shows why passkeys don't work here and takes a recovery code", async () => {
    mockServer({
      "GET /setup": () => ({ body: { needsAdmin: false } }),
      "GET /auth/me": () => ({ status: 401, body: { code: "unauthenticated", message: "x" } }),
      "POST /auth/login": () => ({
        status: 202,
        body: { challenge: "c", step: "totp", expiresAt: "2026-12-01T00:10:00Z", factors: ["passkey", "recovery"], passkeyNote: "passkeys work at https://nas.home.example.net" },
      }),
      ...desktopRoutes,
    });
    renderApp();
    fireEvent.change(await screen.findByLabelText("Username"), { target: { value: "kid" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "kidpassword1" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Enter a recovery code" })).toBeTruthy();
    expect(screen.getByText("passkeys work at https://nas.home.example.net")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Use a passkey" })).toBeNull();
  });

  it("signs in with a passkey and no password", async () => {
    let signedIn = false;
    const sent = mockServer({
      "GET /setup": () => ({ body: { needsAdmin: false } }),
      "GET /auth/me": () => (signedIn ? { body: kid } : { status: 401, body: { code: "unauthenticated", message: "x" } }),
      "POST /auth/passkey/options": () => ({ body: { options: { challenge: "AQID", rpId: "home.example.net", userVerification: "required" }, token: "tok-1" } }),
      "POST /auth/passkey/login": () => {
        signedIn = true;
        return { body: kid };
      },
      ...desktopRoutes,
    });
    renderApp();
    fireEvent.click(await screen.findByRole("button", { name: "Sign in with a passkey" }));
    expect(await screen.findByRole("navigation", { name: "Dock" })).toBeTruthy();
    expect(credentials.get.mock.calls[0]![0].publicKey.userVerification).toBe("required");
    expect((sent["POST /auth/passkey/login"]![0] as { token: string }).token).toBe("tok-1");
  });

  it("explains a cancelled passkey prompt", async () => {
    credentials.get.mockRejectedValueOnce(Object.assign(new Error("x"), { name: "NotAllowedError" }));
    mockServer({
      "GET /setup": () => ({ body: { needsAdmin: false } }),
      "GET /auth/me": () => ({ status: 401, body: { code: "unauthenticated", message: "x" } }),
      "POST /auth/passkey/options": () => ({ body: { options: { challenge: "AQID", rpId: "home.example.net" }, token: "t" } }),
      ...desktopRoutes,
    });
    renderApp();
    fireEvent.click(await screen.findByRole("button", { name: "Sign in with a passkey" }));
    expect(await screen.findByText(/cancelled or timed out/)).toBeTruthy();
  });

  it("adds, lists and names passkeys in Security, with recovery codes for the first", async () => {
    let list: unknown[] = [];
    const sent = mockServer({
      "GET /setup": () => ({ body: { needsAdmin: false } }),
      "GET /auth/me": () => ({ body: kid }),
      "GET /auth/2fa": () => ({ body: kid.twoFactor }),
      "GET /auth/passkeys": () => ({ body: { passkeys: list, available: true, rpId: "home.example.net" } }),
      "POST /auth/passkeys/register": () => ({ body: { options: { challenge: "AQID", rp: { id: "home.example.net", name: "HardlineOS (nas)" }, user: { id: "BAUG", name: "kid", displayName: "Kid" } } } }),
      "POST /auth/passkeys/register/confirm": () => {
        const pk = { id: 5, name: "YubiKey", passwordless: true, userVerified: true, synced: false, aaguid: "", transports: ["usb"], rpId: "home.example.net", createdAt: "2026-12-01T00:00:00Z", lastUsedAt: null, lastUsedIp: "", cloneWarningAt: null };
        list = [pk];
        return { status: 201, body: { passkey: pk, recoveryCodes: ["aaaa-bbbb-cccc-dddd", "eeee-ffff-gggg-hhhh"] } };
      },
      ...desktopRoutes,
    });
    renderApp();
    fireEvent.click(await screen.findByRole("button", { name: /^Account: Kid/ }));
    fireEvent.click(screen.getByRole("menuitem", { name: /Security/ }));
    expect(await screen.findByText(/They work at addresses under home.example.net/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "YubiKey" } });
    fireEvent.click(screen.getByLabelText(/Also sign in with this passkey alone/));
    fireEvent.change(screen.getByLabelText("Your password"), { target: { value: "kidpassword1" } });
    fireEvent.click(screen.getByRole("button", { name: "Add passkey" }));
    expect(await screen.findByRole("list", { name: "Recovery codes" })).toBeTruthy();
    expect(screen.getByText("aaaa-bbbb-cccc-dddd")).toBeTruthy();
    // The password went to the start only; the answer and the choices to the confirmation.
    expect(sent["POST /auth/passkeys/register"]![0]).toEqual({ password: "kidpassword1" });
    const confirm = sent["POST /auth/passkeys/register/confirm"]![0] as { name: string; passwordless: boolean; credential: { response: Record<string, unknown> } };
    expect(confirm.name).toBe("YubiKey");
    expect(confirm.passwordless).toBe(true);
    expect(confirm.credential.response.attestationObject).toBe("AQE");
    expect(new Uint8Array(credentials.create.mock.calls[0]![0].publicKey.user.id)).toEqual(new Uint8Array([4, 5, 6]));
    fireEvent.click(screen.getByRole("button", { name: "I've saved them" }));
    await waitFor(() => expect(screen.getByText("YubiKey")).toBeTruthy());
    expect(screen.getByText("Signs in without password")).toBeTruthy();
  });
});

describe("passkeys in a cluster", () => {
  it("labels shared and server-only passkeys with the reason", () => {
    render(
      <ul>
        <li>
          <PasskeyScope p={{ scope: "cluster", rpId: "home.example.net" }} />
        </li>
        <li>
          <PasskeyScope p={{ scope: "server", scopeReason: "local_account", rpId: "home.example.net" }} />
        </li>
      </ul>,
    );
    expect(screen.getByText("Works on all cluster servers")).toBeTruthy();
    expect(screen.getByText("Shared with every server of the cluster under home.example.net.")).toBeTruthy();
    expect(screen.getByText("This server only")).toBeTruthy();
    expect(screen.getByText(/Local accounts belong to one server/)).toBeTruthy();
  });
});
