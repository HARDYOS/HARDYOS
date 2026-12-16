import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DocumentSigning } from "../control-panel/DocumentSigning";
import { SaveDialog, SignDialog } from "./dialogs";
import { VerifyBanner } from "./PdfEditor";
import type { PdfVerification } from "./pdfApi";

function wrap(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

type Call = { method: string; path: string; body: unknown };
function serve(routes: Record<string, (c: Call) => unknown>, calls: Call[]) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: Request | string, init?: RequestInit) => {
      const req = typeof input === "string" ? new Request(new URL(input, "http://x"), init) : input;
      const path = new URL(req.url).pathname.replace("/api/v1", "");
      const body = req.method === "GET" ? null : await req.clone().json().catch(() => null);
      calls.push({ method: req.method, path, body });
      const h = routes[`${req.method} ${path}`];
      const out = (h ? h({ method: req.method, path, body }) : { __status: 404, code: "not_found", message: path }) as { __status?: number };
      const { __status = 200, ...rest } = out ?? {};
      return new Response(JSON.stringify(rest), { status: __status, headers: { "Content-Type": "application/json" } });
    }),
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("pdf.js bundle", () => {
  it("has no eval-based code (pdf.js 6 dropped isEvalSupported) and no scripting in what the editor loads", () => {
    const require = createRequire(import.meta.url);
    for (const f of ["pdfjs-dist/build/pdf.min.mjs", "pdfjs-dist/build/pdf.worker.min.mjs"]) {
      const src = readFileSync(require.resolve(f), "utf8");
      expect(src, f).not.toMatch(/new Function\s*\(/);
      expect(src, f).not.toMatch(/[^.\w]eval\s*\(/);
    }
  });
});

const sig = (over: Partial<PdfVerification["signatures"][number]> = {}) => ({
  name: "Cade Hardy",
  username: "cade",
  server: "nas",
  issuer: "HardlineOS document signing (nas)",
  serial: "1234",
  signedAt: "2026-12-14T10:00:00Z",
  intact: true,
  wholeFile: true,
  trust: "this_server" as const,
  ...over,
});

describe("verification banner", () => {
  it("is green only when every signature is this server's, intact, and the newest covers the file", () => {
    render(<VerifyBanner loading={false} v={{ signed: true, unchanged: true, trusted: true, server: "nas", signatures: [sig()] }} />);
    const b = screen.getByRole("status");
    expect(b.className).toContain("pdf-verify--good");
    expect(b.textContent).toContain("Signed by Cade Hardy (cade on nas)");
    expect(b.textContent).toContain("unchanged since it was signed");
    expect(b.textContent).toContain("not a government-recognised qualified electronic signature");
  });

  it("lists an earlier signature that covers only an earlier version", () => {
    const a = sig({ wholeFile: false, coveredBytes: 100 });
    const b = sig({ name: "Bob", username: "bob", serial: "99", coveredBytes: 200 });
    render(<VerifyBanner loading={false} v={{ signed: true, unchanged: true, trusted: true, server: "nas", signatures: [a, b] }} />);
    const el = screen.getByRole("status");
    expect(el.textContent).toContain("Signed 2 times");
    expect(el.textContent).toMatch(/Cade Hardy \(cade on nas\).*covers only an earlier version; the file was changed after it, and the changes are covered by the signature of Bob/);
  });

  it("never headlines a name this server doesn't vouch for", () => {
    render(<VerifyBanner loading={false} v={{ signed: true, unchanged: true, trusted: false, server: "nas", signatures: [sig({ trust: "other", name: "Cade Hardy" })] }} />);
    const el = screen.getByRole("status");
    expect(el.className).toContain("pdf-verify--warn");
    expect(el.querySelector("strong")!.textContent).toBe("Signed by a certificate not from this server");
    expect(el.querySelector(".pdf-verify__who")!.textContent).toBe("A certificate not from this server");
    expect(el.textContent).toContain("claims to be “Cade Hardy”");
  });

  it("flags revoked certificates, unsigned changes and broken signatures", () => {
    render(<VerifyBanner loading={false} v={{ signed: true, unchanged: true, trusted: false, server: "nas", signatures: [sig({ trust: "revoked", revokedAt: "2026-12-15T00:00:00Z" })] }} />);
    expect(screen.getByRole("status").textContent).toContain("certificate since revoked");
    expect(screen.getByRole("status").className).toContain("pdf-verify--warn");
    cleanup();
    render(<VerifyBanner loading={false} v={{ signed: true, unchanged: false, trusted: false, server: "nas", signatures: [sig({ wholeFile: false })] }} />);
    expect(screen.getByRole("status").textContent).toContain("Changed after it was signed");
    expect(screen.getByRole("status").textContent).toContain("no one signed the changes");
    cleanup();
    render(<VerifyBanner loading={false} v={{ signed: true, unchanged: false, trusted: false, server: "nas", signatures: [sig({ intact: false, trust: "invalid", problem: "the document was changed after it was signed" })] }} />);
    expect(screen.getByRole("status").className).toContain("pdf-verify--bad");
    expect(screen.getByRole("status").textContent).toContain("Signature broken");
    cleanup();
    const { container } = render(<VerifyBanner loading={false} v={{ signed: false, unchanged: false, trusted: false, server: "nas", signatures: [] }} />);
    expect(container.textContent).toBe("");
  });
});

describe("saving", () => {
  it("saves as a new version beside the original by default", async () => {
    const onSave = vi.fn(async () => undefined);
    render(<SaveDialog name="Contract.pdf" suggested="Contract (edited).pdf" taken={["Contract.pdf"]} writable signed={false} onSave={onSave} onClose={() => undefined} />);
    const d = screen.getByRole("dialog", { name: "Save changes" });
    expect((within(d).getByLabelText("New file's name") as HTMLInputElement).value).toBe("Contract (edited).pdf");
    fireEvent.click(within(d).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSave).toHaveBeenCalledWith({ mode: "new", name: "Contract (edited).pdf" }));
  });

  it("checks the name and never overwrites without write access or a second confirmation", async () => {
    const onSave = vi.fn(async () => undefined);
    const { unmount } = render(
      <SaveDialog name="Contract.pdf" suggested="x.pdf" taken={["Contract.pdf"]} writable={false} signed onSave={onSave} onClose={() => undefined} />,
    );
    let d = screen.getByRole("dialog");
    expect(d.textContent).toContain("This PDF is signed");
    const name = within(d).getByLabelText("New file's name");
    for (const bad of ["../up.pdf", "Contract.pdf", "notes.txt"]) {
      fireEvent.change(name, { target: { value: bad } });
      expect((within(d).getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled, bad).toBe(true);
    }
    expect((within(d).getByRole("radio", { name: /Overwrite/ }) as HTMLInputElement).disabled).toBe(true);
    unmount();

    render(<SaveDialog name="Contract.pdf" suggested="x.pdf" taken={[]} writable signed={false} onSave={onSave} onClose={() => undefined} />);
    d = screen.getByRole("dialog");
    fireEvent.click(within(d).getByRole("radio", { name: /Overwrite/ }));
    const save = within(d).getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.click(within(d).getByRole("checkbox", { name: /replace the original/ }));
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(onSave).toHaveBeenCalledWith({ mode: "overwrite" }));
  });
});

describe("signing", () => {
  it("explains what the signature is, confirms it's you, then signs", async () => {
    const calls: Call[] = [];
    serve(
      {
        "GET /pdf/certificate": () => ({ ca: undefined }),
        "POST /pdf/reauth": (c) => ((c.body as { password?: string }).password === "right" ? { until: "2026-12-14T10:05:00Z" } : { __status: 401, code: "bad_credentials", message: "that password isn't right" }),
      },
      calls,
    );
    const onSign = vi.fn(async () => undefined);
    wrap(<SignDialog name="a.pdf" suggested="a (signed).pdf" taken={[]} writable={false} reauthFresh={false} onSign={onSign} onClose={() => undefined} />);
    const d = screen.getByRole("dialog", { name: "Sign this PDF" });
    expect(d.textContent).toContain("not a government-recognised qualified electronic signature");
    const sign = within(d).getByRole("button", { name: "Sign" }) as HTMLButtonElement;
    expect(sign.disabled).toBe(true);
    fireEvent.change(within(d).getByLabelText("Your password"), { target: { value: "wrong" } });
    fireEvent.click(sign);
    expect(await within(d).findByText("that password isn't right")).toBeTruthy();
    expect(onSign).not.toHaveBeenCalled();
    fireEvent.change(within(d).getByLabelText("Your password"), { target: { value: "right" } });
    fireEvent.click(sign);
    await waitFor(() => expect(onSign).toHaveBeenCalledWith({ saveAs: "new", name: "a (signed).pdf" }, ""));
    expect(calls.filter((c) => c.path === "/pdf/reauth")).toHaveLength(2);
  });
});

describe("Control Panel › Document signing", () => {
  it("shows the earlier signing authorities a restore brought back, with fingerprints", async () => {
    const calls: Call[] = [];
    const fp = "ab".repeat(32);
    serve(
      {
        "GET /pdf/certificates": () => ({
          ca: { subject: "HardlineOS document signing (nas)", sha256: "cd".repeat(32), notAfter: "2046-12-15T00:00:00Z", certificate: "PEM" },
          previousCas: [{ subject: "HardlineOS document signing (old)", sha256: fp, notAfter: "2046-01-01T00:00:00Z", certificate: "PEM" }],
          certificates: [],
        }),
      },
      calls,
    );
    wrap(<DocumentSigning />);
    expect(await screen.findByText("Earlier signing authorities (from a restored backup)")).toBeTruthy();
    expect(screen.getByText("HardlineOS document signing (old)")).toBeTruthy();
    expect(screen.getByText(new RegExp(`SHA-256 ${"ab:".repeat(31)}ab`))).toBeTruthy();
  });
});
