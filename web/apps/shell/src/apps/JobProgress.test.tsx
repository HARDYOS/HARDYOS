import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { JobProgress, jobWarnings } from "./shared";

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
      id: "j1", state: "succeeded", progress: 100, title: "Replace a boot disk", message: "Done, with a warning: …",
      result: { name: "rpool", warnings: ["UEFI boot entries: the firmware took no new boot entry, so the old ones were kept"] },
    });
    expect(await screen.findByText("Replace a boot disk: done, with a warning")).toBeTruthy();
    expect(screen.getByText(/the old ones were kept/)).toBeTruthy();
  });

  it("says done when there are none", async () => {
    showJob({ id: "j2", state: "succeeded", progress: 100, title: "Add a boot disk", message: "", result: { name: "rpool", warnings: [] } });
    expect(await screen.findByText("Add a boot disk: done")).toBeTruthy();
  });

  it("ignores results without a warnings list", () => {
    expect(jobWarnings({ result: null } as never)).toEqual([]);
    expect(jobWarnings({ result: { warnings: "nope" } } as never)).toEqual([]);
    expect(jobWarnings({ result: { warnings: ["a", "", 3] } } as never)).toEqual(["a"]);
  });
});
