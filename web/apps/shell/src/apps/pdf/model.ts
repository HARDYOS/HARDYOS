// The PDF editor's document model (docs/pdf-tools.md, decision 595): the
// pages in their new order (each a page of one of the source PDFs, with
// extra rotation), the markup added on them, and form values. Everything
// is plain data so undo and redo are snapshots, and saving (build.ts)
// turns it into a new PDF with pdf-lib.

export type Rotation = 0 | 90 | 180 | 270;

/** A rectangle in PDF points in the page's own (unrotated) space, origin bottom left. */
export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

/** A page of the edited document: page `index` (0-based) of source `src`. */
export interface PageRef {
  id: string;
  src: number;
  index: number;
  /** Turned this much more than the source page (clockwise). */
  rotation: Rotation;
}

interface AnnotBase {
  id: string;
  /** The PageRef id it's on. */
  page: string;
  rect: Rect;
}

export type Annotation =
  | (AnnotBase & { kind: "highlight" | "underline"; color: string })
  | (AnnotBase & { kind: "text"; text: string; size: number; color: string })
  | (AnnotBase & { kind: "note"; text: string })
  | (AnnotBase & { kind: "image"; data: string });

export type AnnotationKind = Annotation["kind"];

export type FieldValue = string | boolean;

export interface DocState {
  pages: PageRef[];
  annotations: Annotation[];
  /** AcroForm values by field name (fields of the original PDF). */
  fields: Record<string, FieldValue>;
}

export interface History {
  past: DocState[];
  present: DocState;
  future: DocState[];
}

/** How many steps undo keeps. */
export const HISTORY_LIMIT = 100;

let seq = 0;
/** A short unique id for pages and markup. */
export function newId(prefix: string): string {
  seq += 1;
  return `${prefix}${Date.now().toString(36)}${seq.toString(36)}`;
}

/** The pages of one source, in order. */
export function sourcePages(src: number, count: number): PageRef[] {
  return Array.from({ length: count }, (_, index) => ({ id: `s${src}p${index}`, src, index, rotation: 0 as Rotation }));
}

export function initialState(pageCount: number): DocState {
  return { pages: sourcePages(0, pageCount), annotations: [], fields: {} };
}

export function initialHistory(pageCount: number): History {
  return { past: [], present: initialState(pageCount), future: [] };
}

export type Action =
  | { type: "rotate"; ids: string[]; by: 90 | -90 | 180 }
  | { type: "delete"; ids: string[] }
  | { type: "move"; ids: string[]; to: number }
  | { type: "insert"; pages: PageRef[]; at: number }
  | { type: "annotate"; annotation: Annotation }
  | { type: "update"; id: string; patch: Partial<Omit<Annotation, "id" | "kind" | "page">> }
  | { type: "unannotate"; id: string }
  | { type: "field"; name: string; value: FieldValue };

const turn = (r: Rotation, by: number): Rotation => ((((r + by) % 360) + 360) % 360) as Rotation;

/** Applies one action; the same state back when nothing changes. */
export function reduce(s: DocState, a: Action): DocState {
  switch (a.type) {
    case "rotate": {
      if (a.ids.length === 0) return s;
      const ids = new Set(a.ids);
      return { ...s, pages: s.pages.map((p) => (ids.has(p.id) ? { ...p, rotation: turn(p.rotation, a.by) } : p)) };
    }
    case "delete": {
      const ids = new Set(a.ids);
      const pages = s.pages.filter((p) => !ids.has(p.id));
      // A document keeps at least one page.
      if (pages.length === s.pages.length || pages.length === 0) return s;
      return { ...s, pages, annotations: s.annotations.filter((x) => !ids.has(x.page)) };
    }
    case "move": {
      // Moves the pages (kept in their current order) so the first of them lands at `to`
      // in the list without them.
      const ids = new Set(a.ids);
      const moving = s.pages.filter((p) => ids.has(p.id));
      if (moving.length === 0) return s;
      const rest = s.pages.filter((p) => !ids.has(p.id));
      const at = Math.max(0, Math.min(rest.length, a.to));
      const pages = [...rest.slice(0, at), ...moving, ...rest.slice(at)];
      if (pages.every((p, i) => p === s.pages[i])) return s;
      return { ...s, pages };
    }
    case "insert": {
      if (a.pages.length === 0) return s;
      const at = Math.max(0, Math.min(s.pages.length, a.at));
      return { ...s, pages: [...s.pages.slice(0, at), ...a.pages, ...s.pages.slice(at)] };
    }
    case "annotate":
      if (!s.pages.some((p) => p.id === a.annotation.page)) return s;
      return { ...s, annotations: [...s.annotations, a.annotation] };
    case "update": {
      let changed = false;
      const annotations = s.annotations.map((x) => {
        if (x.id !== a.id) return x;
        changed = true;
        return { ...x, ...a.patch } as Annotation;
      });
      return changed ? { ...s, annotations } : s;
    }
    case "unannotate": {
      const annotations = s.annotations.filter((x) => x.id !== a.id);
      return annotations.length === s.annotations.length ? s : { ...s, annotations };
    }
    case "field":
      if (s.fields[a.name] === a.value) return s;
      return { ...s, fields: { ...s.fields, [a.name]: a.value } };
  }
}

/** Applies an action as one undoable step. */
export function apply(h: History, a: Action): History {
  const next = reduce(h.present, a);
  if (next === h.present) return h;
  return { past: [...h.past, h.present].slice(-HISTORY_LIMIT), present: next, future: [] };
}

export function undo(h: History): History {
  const prev = h.past[h.past.length - 1];
  if (!prev) return h;
  return { past: h.past.slice(0, -1), present: prev, future: [h.present, ...h.future] };
}

export function redo(h: History): History {
  const next = h.future[0];
  if (!next) return h;
  return { past: [...h.past, h.present], present: next, future: h.future.slice(1) };
}

/** Whether the document differs from the file as opened. */
export function isEdited(s: DocState, pageCount: number): boolean {
  if (s.annotations.length > 0 || Object.keys(s.fields).length > 0) return true;
  if (s.pages.length !== pageCount) return true;
  return s.pages.some((p, i) => p.src !== 0 || p.index !== i || p.rotation !== 0);
}

// ---- names -------------------------------------------------------------------

function stem(name: string): string {
  return name.toLowerCase().endsWith(".pdf") ? name.slice(0, -4) : name;
}

/** "a.pdf" -> "a (edited).pdf", then "a (edited 2).pdf"… avoiding names taken. */
export function versionName(name: string, taken: string[], label = "edited"): string {
  const have = new Set(taken.map((t) => t.toLowerCase()));
  for (let n = 1; ; n++) {
    const candidate = `${stem(name)} (${label}${n > 1 ? ` ${n}` : ""}).pdf`;
    if (!have.has(candidate.toLowerCase())) return candidate;
  }
}

/** 1-based page numbers as ranges: [1,2,3,5] -> "1-3, 5". */
export function pageRanges(nums: number[]): string {
  const sorted = [...new Set(nums)].sort((a, b) => a - b);
  const out: string[] = [];
  for (let i = 0; i < sorted.length; ) {
    let j = i;
    while (j + 1 < sorted.length && sorted[j + 1] === sorted[j]! + 1) j++;
    out.push(i === j ? `${sorted[i]}` : `${sorted[i]}-${sorted[j]}`);
    i = j + 1;
  }
  return out.join(", ");
}

/** The name for pages split off: "a (pages 1-3).pdf". */
export function splitName(name: string, nums: number[], taken: string[]): string {
  const label = nums.length === 1 ? `page ${nums[0]}` : `pages ${pageRanges(nums)}`;
  return versionName(name, taken, label);
}

/** What's wrong with a save-as name, or null. One name in the same folder, ending in .pdf. */
export function pdfNameProblem(name: string, taken: string[] = []): string | null {
  const n = name.trim();
  if (!n) return "Type a name.";
  if (n.includes("/") || n.includes("\\")) return "Names can't contain / or \\.";
  if (n === "." || n === ".." || n.includes("\0")) return "That name isn't allowed.";
  if (/[\u0000-\u001f\u007f]/.test(n)) return "That name isn't allowed.";
  if (n.toLowerCase().startsWith(".hardyos")) return "That name is kept for HardlineOS.";
  if (new TextEncoder().encode(n).length > 200) return "That name is too long.";
  if (!n.toLowerCase().endsWith(".pdf") || n.length < 5) return "The name must end in .pdf.";
  if (taken.some((t) => t.toLowerCase() === n.toLowerCase())) return "Something with that name is already here.";
  return null;
}
