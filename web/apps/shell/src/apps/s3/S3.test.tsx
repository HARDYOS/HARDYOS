import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { gibToBytes } from "../control-panel/S3Storage";
import { BucketBrowser } from "./BucketBrowser";
import { ApiFailure } from "../../api";
import { S3_WAITING_MESSAGE, bucketNameProblem, keyProblem, leaf, prefixCrumbs, s3ErrorMessage, uploadObject } from "./s3Api";

type Call = { method: string; path: string; body?: unknown };

const json = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { "Content-Type": "application/json" } });

function serve(calls: Call[], handle: (method: string, path: string, url: URL, body: unknown) => Response | undefined) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: Request | string, init?: RequestInit) => {
      const req = typeof input === "string" ? new Request(new URL(input, "http://x"), init) : input;
      const url = new URL(req.url);
      const path = url.pathname.replace("/api/v1", "");
      let body: unknown;
      const ct = req.headers.get("Content-Type") ?? "";
      if (req.method !== "GET" && ct.includes("json")) body = await req.json();
      calls.push({ method: req.method, path, body });
      return handle(req.method, path, url, body) ?? json({ code: "not_found", message: path }, 404);
    }),
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("waiting for an administrator", () => {
  it("spells out the waiting answer and leaves others alone", () => {
    expect(s3ErrorMessage(new ApiFailure(503, "waiting_for_admin", "x"))).toBe(S3_WAITING_MESSAGE);
    expect(s3ErrorMessage(new ApiFailure(503, "error", "busy"))).toBe("busy");
    expect(s3ErrorMessage(new ApiFailure(404, "not_found", "no bucket"))).toBe("no bucket");
  });
});

describe("names", () => {
  it("checks bucket names like the server", () => {
    expect(bucketNameProblem("alice-photos")).toBeNull();
    for (const bad of ["ab", "Alice", "a.b", "-ab", "ab-", "a--b", "xn-abc", "192.168.1.1", "a_b"]) expect(bucketNameProblem(bad)).not.toBeNull();
  });
  it("refuses object names that aren't plain paths", () => {
    expect(keyProblem("photos/2026/cat.jpg")).toBeNull();
    expect(keyProblem("folder/")).toBeNull();
    for (const bad of ["", "../etc/passwd", "a//b", "a/./b", "/abs", "a\\b", "a\u0000b"]) expect(keyProblem(bad)).not.toBeNull();
  });
  it("splits folders for breadcrumbs", () => {
    expect(prefixCrumbs("a/b/")).toEqual([
      ["a/", "a"],
      ["a/b/", "b"],
    ]);
    expect(leaf("a/b/c.txt")).toBe("c.txt");
    expect(leaf("a/b/")).toBe("b");
  });
  it("reads limits in GiB", () => {
    expect(gibToBytes("")).toBe(0);
    expect(gibToBytes("1.5")).toBe(1.5 * 1024 ** 3);
    expect(gibToBytes("-3")).toBe(0);
  });
});

describe("uploads", () => {
  it("sends a file as parts of partSize, then completes", async () => {
    const calls: Call[] = [];
    serve(calls, (m, p) => {
      if (m === "POST" && p === "/s3/buckets/b1/uploads") return json({ id: "up1", partSize: 4, parts: 3 }, 201);
      if (m === "PUT" && p.startsWith("/s3/uploads/up1/parts/")) return new Response(null, { status: 204 });
      if (m === "POST" && p === "/s3/uploads/up1/complete") return new Response(null, { status: 204 });
      return undefined;
    });
    const seen: number[] = [];
    await uploadObject("b1", "x.bin", new Blob(["0123456789"]), (pr) => seen.push(pr.sent));
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      "POST /s3/buckets/b1/uploads",
      "PUT /s3/uploads/up1/parts/1",
      "PUT /s3/uploads/up1/parts/2",
      "PUT /s3/uploads/up1/parts/3",
      "POST /s3/uploads/up1/complete",
    ]);
    expect(seen).toEqual([4, 8, 10]);
  });
  it("cancels the upload when a part fails", async () => {
    const calls: Call[] = [];
    serve(calls, (m, p) => {
      if (m === "POST" && p === "/s3/buckets/b1/uploads") return json({ id: "up2", partSize: 4, parts: 2 }, 201);
      if (m === "PUT") return json({ code: "quota", message: "that's more than the storage limit leaves room for" }, 507);
      if (m === "DELETE" && p === "/s3/uploads/up2") return new Response(null, { status: 204 });
      return undefined;
    });
    await expect(uploadObject("b1", "x.bin", new Blob(["01234567"]))).rejects.toThrow(/storage limit/);
    expect(calls.some((c) => c.method === "DELETE" && c.path === "/s3/uploads/up2")).toBe(true);
  });
});

describe("the bucket browser", () => {
  function show(access: "owner" | "read") {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <BucketBrowser bucket={{ name: "family", access }} />
      </QueryClientProvider>,
    );
  }
  const listing = (prefix: string) =>
    prefix === ""
      ? { objects: [{ key: "notes.txt", size: 2048, lastModified: "2026-12-01T10:00:00Z", etag: "x" }], prefixes: ["photos/"], next: "", hidden: 1 }
      : { objects: [{ key: "photos/cat.jpg", size: 10, lastModified: "2026-12-01T10:00:00Z", etag: "y" }], prefixes: [], next: "", hidden: 0 };

  it("lists folders and files, opens a folder, and deletes after confirming", async () => {
    const calls: Call[] = [];
    serve(calls, (m, p, url) => {
      if (p === "/s3") return json({ enabled: true, endpoint: "https://nas:44700", publicEndpoint: "", region: "us-east-1", used: 0, limit: 0, maxBuckets: 100 });
      if (m === "GET" && p === "/s3/buckets/family/objects") return json(listing(url.searchParams.get("prefix") ?? ""));
      if (m === "POST" && p === "/s3/buckets/family/objects/delete") return json({ deleted: 1 });
      return undefined;
    });
    show("owner");
    expect(await screen.findByText("notes.txt")).toBeTruthy();
    expect(screen.getByText(/1 names here aren't plain paths/)).toBeTruthy();
    const link = screen.getByRole("link", { name: "Download notes.txt" }) as HTMLAnchorElement;
    expect(link.getAttribute("href")).toBe("/api/v1/s3/buckets/family/download?key=notes.txt");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select notes.txt" }));
    fireEvent.click(screen.getByRole("button", { name: /Delete \(1\)/ }));
    expect(await screen.findByText(/Delete 1 object\?/)).toBeTruthy();
    expect(calls.some((c) => c.path.endsWith("/objects/delete"))).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/objects/delete"))).toBe(true));
    expect(calls.find((c) => c.path.endsWith("/objects/delete"))?.body).toEqual({ keys: ["notes.txt"] });
    fireEvent.click(screen.getByRole("button", { name: /photos/ }));
    expect(await screen.findByText("cat.jpg")).toBeTruthy();
  });

  it("has no upload or delete on a read-only share", async () => {
    serve([], (m, p, url) => {
      if (p === "/s3") return json({ enabled: true, endpoint: "", publicEndpoint: "", region: "us-east-1", used: 0, limit: 0, maxBuckets: 100 });
      if (m === "GET" && p === "/s3/buckets/family/objects") return json(listing(url.searchParams.get("prefix") ?? ""));
      return undefined;
    });
    show("read");
    expect(await screen.findByText("notes.txt")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Upload/ })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "Select notes.txt" })).toBeNull();
  });
});
