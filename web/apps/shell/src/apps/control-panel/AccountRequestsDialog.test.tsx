import type { SignupRequestRecord, SignupSettingsView } from "@hardy/api-client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApproveDialog } from "./AccountRequests";

const view: SignupSettingsView = {
  enabled: true,
  allowPublic: false,
  domain: true,
  netbios: "HOME",
  homes: "",
  defaultQuotaBytes: 0,
  mail: "",
  email: "",
  pending: 1,
  maxPending: 50,
  maxPendingPerAddr: 3,
};

const req: SignupRequestRecord = {
  id: 7, username: "ruth", displayName: "Ruth", email: "", note: "", origin: "home", from: "192.168.1.0/24 (home)", state: "pending",
  createdAt: "", expiresAt: "", decidedAt: null, decidedBy: "", rejectReason: "", finalUsername: "", accountSource: "", principal: "",
  groups: [], quotaBytes: null, steps: [], provisioned: false, jobId: "", mailed: false,
};

function wrap(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("approve dialog", () => {
  it("asks again for a confirmation once the groups change", async () => {
    const bodies: unknown[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: Request | string, init?: RequestInit) => {
        const r = typeof input === "string" ? new Request(new URL(input, "http://x"), init) : input;
        const path = new URL(r.url).pathname.replace("/api/v1", "");
        const json = (status: number, v: unknown) => new Response(JSON.stringify(v), { status, headers: { "Content-Type": "application/json" } });
        if (path === "/domain/groups") {
          return json(200, { groups: [{ name: "Family", sid: "S-1-5-21-1-2-3-1104", members: [] }, { name: "Helpers", sid: "S-1-5-21-1-2-3-1110", members: [] }, { name: "Domain Admins", sid: "S-1-5-21-1-2-3-512", members: ["Helpers"] }] });
        }
        bodies.push(await r.clone().json());
        return json(400, { code: "confirm_required", message: "Helpers give power over the domain or this server; confirm (confirmPrivileged) to approve with them" });
      }),
    );
    wrap(<ApproveDialog r={req} view={view} onClose={() => {}} onStarted={() => {}} />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Helpers" }));
    fireEvent.click(screen.getByRole("button", { name: "Approve and set up" }));
    // hardyd found Helpers powerful (nested): the dialog asks to confirm.
    const confirm = await screen.findByRole("checkbox", { name: /I want to give ruth this power/ });
    fireEvent.click(confirm);
    expect((confirm as HTMLInputElement).checked).toBe(true);
    // Another group: the earlier answer and the confirmation are gone.
    fireEvent.click(screen.getByRole("checkbox", { name: "Family" }));
    await waitFor(() => expect(screen.queryByRole("checkbox", { name: /I want to give ruth this power/ })).toBeNull());
    expect(bodies).toHaveLength(1);
    expect((screen.getByRole("button", { name: "Approve and set up" }) as HTMLButtonElement).disabled).toBe(false);
    // A powerful group picked now needs its own confirmation.
    fireEvent.click(screen.getByRole("checkbox", { name: "Domain Admins" }));
    const again = await screen.findByRole("checkbox", { name: /I want to give ruth this power/ });
    expect((again as HTMLInputElement).checked).toBe(false);
    expect((screen.getByRole("button", { name: "Approve and set up" }) as HTMLButtonElement).disabled).toBe(true);
  });
});
