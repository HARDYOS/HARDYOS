import type { PDFDocumentLoadingTask, PDFDocumentProxy } from "pdfjs-dist";

// pdf.js, bundled (no CDN): the library and its worker are loaded only
// when a PDF is opened. Safety settings (decision 599): no XFA, no
// scripting (the viewer's scripting sandbox isn't loaded at all, so PDF
// JavaScript never runs), no WebAssembly (the desktop's CSP has no
// 'wasm-unsafe-eval'), and pdf.js 6 has no eval-based code paths (the
// old isEvalSupported switch is gone; pdf.test.ts checks the bundle).
// Large files open by range requests: pages are fetched as they're shown.

let lib: Promise<typeof import("pdfjs-dist")> | null = null;

export function pdfjs(): Promise<typeof import("pdfjs-dist")> {
  lib ??= Promise.all([import("pdfjs-dist"), import("pdfjs-dist/build/pdf.worker.min.mjs?url")]).then(([m, worker]) => {
    m.GlobalWorkerOptions.workerSrc = worker.default;
    return m;
  });
  return lib;
}

/** The options every document is opened with. */
export const SAFE_OPTIONS = {
  enableXfa: false,
  useWasm: false,
  isEvalSupported: false,
  // Range requests, and nothing fetched ahead of what's shown.
  disableAutoFetch: true,
  disableStream: true,
  rangeChunkSize: 1 << 20,
  // Images bigger than this many pixels aren't decoded.
  maxImageSize: 40_000_000,
  stopAtErrors: false,
  withCredentials: true,
} as const;

export async function openPdf(url: string): Promise<{ task: PDFDocumentLoadingTask; doc: PDFDocumentProxy }> {
  const m = await pdfjs();
  const task = m.getDocument({ url, ...SAFE_OPTIONS } as Parameters<typeof m.getDocument>[0]);
  return { task, doc: await task.promise };
}
