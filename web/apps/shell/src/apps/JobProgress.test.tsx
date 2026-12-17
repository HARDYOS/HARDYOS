import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { JobProgress, jobCatalogSource, jobWarnings } from "./shared";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function showJob(job: Record<string, unknown>) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(job), { status: 200, headers: { "Content-Type": "application/json" } })),
  );
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <JobProgress id={String(job.id)} />
    </QueryClientProvider>,
  );
}

describe("JobProgress", () => {
  it("shows the warnings of a job that succeeded (decision 571)", async () => {
    showJob({
      id: "j1", kind: "storage.boot.replace", state: "succeeded", progress: 100, title: "Replace a boot disk", message: "Done, with a warning: …",
      result: { name: "rpool", warnings: ["UEFI boot entries: the firmware took no new boot entry, so the old ones were kept"] },
    });
    expect(await screen.findByText("Replace a boot disk: done, with a warning")).toBeTruthy();
    expect(screen.getByText(/the old ones were kept/)).toBeTruthy();
    expect(screen.getByText("storage.boot.replace:")).toBeTruthy();
    expect(screen.queryByText(/app's catalog/)).toBeNull();
  });

  it("prefixes every warning with the job kind, as text, and labels catalog text", async () => {
    showJob({
      id: "j3", kind: "apps.install", state: "succeeded", progress: 100, title: "Install Evil", message: "",
      params: { sourceName: "Friends" },
      result: { warnings: ["<img src=x onerror=alert(1)> needs 4096 MB of memory", "second"] },
    });
    expect(await screen.findByText("Install Evil: done, with 2 warnings")).toBeTruthy();
    const items = screen.getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(items[0]?.textContent).toBe("apps.install: <img src=x onerror=alert(1)> needs 4096 MB of memory");
    expect(items[0]?.querySelector("img")).toBeNull();
    expect(screen.getByText("Names and text in these lines come from the app's catalog (Friends).")).toBeTruthy();
  });

  it("labels which jobs carry catalog text", () => {
    expect(jobCatalogSource({ kind: "apps.update", params: {} } as never)).toBe("");
    expect(jobCatalogSource({ kind: "vms.create", params: { sourceName: "Friends" } } as never)).toBe("Friends");
    expect(jobCatalogSource({ kind: "storage.boot.attach", params: null } as never)).toBeUndefined();
  });

  it("says done when there are none", async () => {
    showJob({ id: "j2", kind: "storage.boot.attach", state: "succeeded", progress: 100, title: "Add a boot disk", message: "", result: { name: "rpool", warnings: [] } });
    expect(await screen.findByText("Add a boot disk: done")).toBeTruthy();
  });

  it("ignores results without a warnings list", () => {
    expect(jobWarnings({ result: null } as never)).toEqual([]);
    expect(jobWarnings({ result: { warnings: "nope" } } as never)).toEqual([]);
    expect(jobWarnings({ result: { warnings: ["a", "", 3] } } as never)).toEqual(["a"]);
  });
});
