import { type BuildOptions, buildPdf } from "./build";
import type { DocState } from "./model";

export interface BuildRequest {
  sources: ArrayBuffer[];
  state: DocState;
  opts: BuildOptions;
}

export type BuildResponse = { ok: true; bytes: Uint8Array } | { ok: false; error: string; known: boolean };

/** Builds in a worker when the browser has them (always on the desktop), else here. */
export async function runBuild(sources: Uint8Array[], state: DocState, opts: BuildOptions = {}): Promise<Uint8Array> {
  if (typeof Worker === "undefined") return buildPdf(sources, state, opts);
  const worker = new Worker(new URL("./save.worker.ts", import.meta.url), { type: "module" });
  try {
    return await new Promise<Uint8Array>((resolve, reject) => {
      worker.onmessage = (e: MessageEvent<BuildResponse>) => (e.data.ok ? resolve(e.data.bytes) : reject(new Error(e.data.error)));
      worker.onerror = (e) => reject(new Error(e.message || "saving failed"));
      // Copies: the sources stay usable for the next save.
      const req: BuildRequest = { sources: sources.map((s) => s.slice().buffer as ArrayBuffer), state, opts };
      worker.postMessage(req, req.sources);
    });
  } finally {
    worker.terminate();
  }
}
