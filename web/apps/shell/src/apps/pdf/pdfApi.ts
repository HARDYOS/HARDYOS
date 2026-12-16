import type { components } from "@hardy/api-client";
import { useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api";
import { downloadUrl, join } from "../files/paths";
import { uploadFile, waitJob } from "../files/fileApi";

// The PDF editor's side of the API: reading and saving go through the
// ordinary files API (as the person, so their permissions apply to every
// source); signing, verification, saved signatures and certificates have
// their own endpoints (/pdf/*).

export type PdfVerification = components["schemas"]["PdfVerification"];
export type PdfSignatureInfo = components["schemas"]["PdfSignatureInfo"];
export type PdfSavedSignature = components["schemas"]["PdfSavedSignature"];
export type PdfSignRequest = components["schemas"]["PdfSignRequest"];
export type PdfCertificate = components["schemas"]["PdfCertificate"];

/** The window id prefix of PDF editor windows (":" share ":" path follows). */
export const PDF_EDITOR = "os.hardy.pdf";
export const pdfEditorWindowId = (share: string, path: string) => `${PDF_EDITOR}:${share}:${path}`;

/** The size up to which PDFs are signed and checked on the server. */
export const SERVER_PDF_LIMIT = 64 * 1024 * 1024;

export const fileUrl = (share: string, path: string) => downloadUrl(share, [path]);

/** Reads a file the person can read (the files API checks). */
export async function fetchBytes(share: string, path: string, signal?: AbortSignal): Promise<Uint8Array> {
  const res = await fetch(fileUrl(share, path), { credentials: "same-origin", signal });
  if (!res.ok) {
    const e = (await res.json().catch(() => ({}))) as { message?: string };
    throw new Error(e.message ?? `couldn't read the file (${res.status})`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

/** Names in a folder (to pick a free name). */
export async function namesIn(share: string, dir: string): Promise<string[]> {
  const r = await unwrap(api.GET("/files/list", { params: { query: { share, path: dir } } }));
  return r.entries.map((e) => e.name);
}

/**
 * Saves bytes through the normal upload path: a new file beside the
 * original (never replacing anything), or, only when asked and allowed,
 * over it (the files API refuses without write access; snapshots keep
 * the old copy).
 */
export async function saveBytes(bytes: Uint8Array, share: string, dir: string, name: string, overwrite: boolean) {
  const file = new File([bytes as Uint8Array<ArrayBuffer>], name, { type: "application/pdf" });
  return uploadFile(file, share, join(dir, name), { overwrite });
}

export const verifyKey = (share: string, path: string) => ["pdf", "verify", share, path] as const;

export const useVerification = (share: string, path: string, enabled: boolean) =>
  useQuery({
    queryKey: verifyKey(share, path),
    queryFn: () => unwrap(api.GET("/pdf/verify", { params: { query: { share, path } } })),
    enabled,
    retry: false,
    staleTime: 60_000,
  });

export const signaturesKey = ["pdf", "signatures"] as const;

export const useSavedSignatures = () =>
  useQuery({ queryKey: signaturesKey, queryFn: () => unwrap(api.GET("/pdf/signatures")).then((r) => r.signatures) });

export const signatureImageUrl = (id: number) => `/api/v1/pdf/signatures/${id}/image`;

export const saveSignature = (name: string, kind: "drawn" | "typed" | "image", image: string) =>
  unwrap(api.POST("/pdf/signatures", { body: { name, kind, image } }));

export const deleteSignature = (id: number) => unwrap(api.DELETE("/pdf/signatures/{id}", { params: { path: { id } } }));

export const reauth = (body: { password?: string; code?: string }) => unwrap(api.POST("/pdf/reauth", { body }));

export const signPdf = (body: PdfSignRequest) => unwrap(api.POST("/pdf/sign", { body }));

export const useMyCertificate = () => useQuery({ queryKey: ["pdf", "certificate"], queryFn: () => unwrap(api.GET("/pdf/certificate")), retry: false });

export const useCertificates = () => useQuery({ queryKey: ["pdf", "certificates"], queryFn: () => unwrap(api.GET("/pdf/certificates")) });

/** Revoking and reissuing run as jobs (audited); these wait for them. */
export const revokeCertificate = (id: number, confirm: string) =>
  unwrap(api.POST("/pdf/certificates/{id}/revoke", { params: { path: { id } }, body: { confirm } })).then((r) => waitJob(r.job));

export const reissueCertificate = (id: number, confirm: string) =>
  unwrap(api.POST("/pdf/certificates/{id}/reissue", { params: { path: { id } }, body: { confirm } })).then((r) => waitJob(r.job));
