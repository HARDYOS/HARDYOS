import type { S3Bucket, S3Info, S3Listing } from "@hardy/api-client";
import { useQuery } from "@tanstack/react-query";
import { ApiFailure, api, errorMessage, unwrap } from "../../api";

/** S3 storage (docs/s3.md): what the S3 Buckets app and File Manager use. */

/** Shown when S3 storage waits for an administrator's decision (503 waiting_for_admin). */
export const S3_WAITING_MESSAGE =
  "S3 storage is waiting for an administrator. It found accounts HardlineOS has no records of, and nobody new can use it until an administrator decides in Control Panel › S3 Storage. Try again later.";

/** Whether err is S3 storage waiting for an administrator. */
export const isS3Waiting = (err: unknown) => err instanceof ApiFailure && err.status === 503 && err.code === "waiting_for_admin";

/** An S3 error for a person, with the waiting case spelled out. */
export function s3ErrorMessage(err: unknown): string {
  return isS3Waiting(err) ? S3_WAITING_MESSAGE : errorMessage(err);
}

/** err for an ErrorBox, with the waiting case spelled out. */
export const s3Error = (err: unknown): unknown => (isS3Waiting(err) ? new Error(S3_WAITING_MESSAGE) : err);

export const s3Keys = {
  info: ["s3", "info"] as const,
  buckets: (all: boolean) => ["s3", "buckets", all] as const,
  objects: (bucket: string, prefix: string) => ["s3", "objects", bucket, prefix] as const,
  keys: (all: boolean) => ["s3", "keys", all] as const,
  settings: ["s3", "settings"] as const,
  people: ["s3", "people"] as const,
  snapshots: ["s3", "snapshots"] as const,
};

export const useS3Info = () => useQuery({ queryKey: s3Keys.info, queryFn: () => unwrap(api.GET("/s3")), staleTime: 30_000 });

export const useBuckets = (all = false, enabled = true) =>
  useQuery({ queryKey: s3Keys.buckets(all), queryFn: () => unwrap(api.GET("/s3/buckets", { params: { query: all ? { all: "1" } : {} } })), enabled });

export const useObjects = (bucket: string, prefix: string) =>
  useQuery({
    queryKey: s3Keys.objects(bucket, prefix),
    queryFn: async () => {
      // Every page of the folder (500 a page; folders are rarely larger).
      const out: S3Listing = { objects: [], prefixes: [], next: "", hidden: 0 };
      let token = "";
      for (let i = 0; i < 20; i++) {
        const page = await unwrap(
          api.GET("/s3/buckets/{bucket}/objects", { params: { path: { bucket }, query: { prefix, ...(token ? { token } : {}) } } }),
        );
        out.objects.push(...page.objects);
        out.prefixes.push(...page.prefixes);
        out.hidden += page.hidden;
        token = page.next;
        if (!token) break;
      }
      out.next = token;
      return out;
    },
  });

export const useAccessKeys = (all = false) =>
  useQuery({ queryKey: s3Keys.keys(all), queryFn: () => unwrap(api.GET("/s3/keys", { params: { query: all ? { all: "1" } : {} } })) });

/** A bucket's name: 3-63 lower-case letters, digits and hyphens (no dots, no "--"). */
export function bucketNameProblem(name: string): string | null {
  if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(name)) return "3-63 lower-case letters, digits and hyphens, starting and ending with a letter or digit";
  if (name.includes("--") || name.startsWith("xn-") || name.startsWith("sthree-") || name.endsWith("-s3alias")) return "That name is reserved by S3";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(name)) return "A bucket's name can't look like an address";
  return null;
}

/** An object or folder name the desktop accepts (no empty, "." or ".." parts). */
export function keyProblem(key: string): string | null {
  if (!key || new TextEncoder().encode(key).length > 1024) return "1-1024 bytes";
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\\]/.test(key)) return "No control characters or backslashes";
  const parts = key.replace(/\/$/, "").split("/");
  if (parts.some((p) => p === "" || p === "." || p === "..")) return "No empty, “.” or “..” parts";
  return null;
}

/** The folders above prefix, for breadcrumbs: [["", "bucket"], ["a/", "a"], ["a/b/", "b"]]. */
export function prefixCrumbs(prefix: string): [string, string][] {
  const out: [string, string][] = [];
  let acc = "";
  for (const p of prefix.split("/").filter(Boolean)) {
    acc += `${p}/`;
    out.push([acc, p]);
  }
  return out;
}

/** The last part of a key or prefix. */
export const leaf = (key: string) => key.replace(/\/$/, "").split("/").pop() ?? key;

export const downloadUrl = (bucket: string, key: string) =>
  `/api/v1/s3/buckets/${encodeURIComponent(bucket)}/download?key=${encodeURIComponent(key)}`;

export interface UploadProgress {
  sent: number;
  total: number;
}

/**
 * Uploads a file through hardyd: a multipart upload, partSize bytes a part
 * (the last one shorter), one part at a time.
 */
export async function uploadObject(bucket: string, key: string, file: Blob, onProgress?: (p: UploadProgress) => void, signal?: AbortSignal) {
  const start = await unwrap(api.POST("/s3/buckets/{bucket}/uploads", { params: { path: { bucket } }, body: { key, size: file.size } }));
  try {
    for (let n = 1; n <= start.parts; n++) {
      if (signal?.aborted) throw new DOMException("cancelled", "AbortError");
      const part = file.slice((n - 1) * start.partSize, Math.min(n * start.partSize, file.size));
      const res = await fetch(`/api/v1/s3/uploads/${encodeURIComponent(start.id)}/parts/${n}`, {
        method: "PUT",
        headers: { "X-HardyOS-Request": "1", "Content-Type": "application/octet-stream" },
        body: part,
        credentials: "same-origin",
        signal,
      });
      if (!res.ok) {
        let msg = `upload failed (${res.status})`;
        try {
          msg = ((await res.json()) as { message?: string }).message ?? msg;
        } catch {
          /* not JSON */
        }
        throw new Error(msg);
      }
      onProgress?.({ sent: Math.min(n * start.partSize, file.size), total: file.size });
    }
    await unwrap(api.POST("/s3/uploads/{id}/complete", { params: { path: { id: start.id } } }));
  } catch (err) {
    await api.DELETE("/s3/uploads/{id}", { params: { path: { id: start.id } } }).catch(() => undefined);
    throw err;
  }
}

export type { S3Bucket, S3Info };
