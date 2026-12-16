/// <reference lib="webworker" />
import { BuildError, buildPdf } from "./build";
import type { BuildRequest, BuildResponse } from "./runBuild";

// Builds the edited PDF off the main thread, so a 200-page or 50 MB file
// doesn't freeze the desktop while it's saved.
self.onmessage = async (e: MessageEvent<BuildRequest>) => {
  const { sources, state, opts } = e.data;
  try {
    const bytes = await buildPdf(
      sources.map((b) => new Uint8Array(b)),
      state,
      opts,
    );
    const msg: BuildResponse = { ok: true, bytes };
    (self as unknown as Worker).postMessage(msg, [bytes.buffer]);
  } catch (err) {
    const msg: BuildResponse = { ok: false, error: err instanceof Error ? err.message : String(err), known: err instanceof BuildError };
    (self as unknown as Worker).postMessage(msg);
  }
};
