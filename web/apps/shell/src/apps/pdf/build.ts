import {
  BlendMode,
  type PDFField,
  PDFCheckBox,
  PDFDocument,
  PDFDropdown,
  type PDFFont,
  PDFHexString,
  PDFOptionList,
  type PDFPage,
  PDFRadioGroup,
  type PDFRef,
  PDFTextField,
  StandardFonts,
  degrees,
  rgb,
} from "pdf-lib";
import type { Annotation, DocState } from "./model";

// Saving (decision 595): the original PDF is loaded with pdf-lib, its form
// filled, its pages put in the new order (pages of other PDFs copied in),
// turned, and the markup drawn on them. It runs in a worker for big files
// (save.worker.ts); nothing here touches the DOM.

export class BuildError extends Error {}

export interface BuildOptions {
  /** Only these pages (PageRef ids, in document order): splitting. */
  only?: string[];
  /** Who wrote the notes (their name in the note). */
  author?: string;
}

function hexColor(c: string): ReturnType<typeof rgb> {
  const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(c);
  if (!m) return rgb(0, 0, 0);
  return rgb(parseInt(m[1]!, 16) / 255, parseInt(m[2]!, 16) / 255, parseInt(m[3]!, 16) / 255);
}

/** Keeps what the standard font can encode; the rest becomes "?". */
export function encodable(font: PDFFont, text: string): string {
  let out = "";
  for (const ch of text) {
    try {
      font.encodeText(ch);
      out += ch;
    } catch {
      out += "?";
    }
  }
  return out;
}

function dataBytes(data: string): { bytes: Uint8Array; png: boolean } {
  const m = /^data:image\/(png|jpeg);base64,(.*)$/.exec(data);
  if (!m) throw new BuildError("An image couldn't be read.");
  const bin = atob(m[2]!);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return { bytes, png: m[1] === "png" };
}

async function load(bytes: Uint8Array, what: string): Promise<PDFDocument> {
  try {
    return await PDFDocument.load(bytes, { updateMetadata: false });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/encrypt/i.test(msg)) throw new BuildError(`${what} is encrypted; encrypted PDFs can be viewed but not changed here.`);
    throw new BuildError(`${what} couldn't be read as a PDF.`);
  }
}

function fillField(field: PDFField, value: string | boolean) {
  if (field instanceof PDFTextField) field.setText(typeof value === "string" ? value : value ? "Yes" : "");
  else if (field instanceof PDFCheckBox) {
    if (value === true || value === "true") field.check();
    else field.uncheck();
  } else if (field instanceof PDFDropdown) {
    if (typeof value === "string" && value) field.select(value);
    else field.clear();
  } else if (field instanceof PDFOptionList) {
    if (typeof value === "string" && value) field.select(value);
    else field.clear();
  } else if (field instanceof PDFRadioGroup) {
    if (typeof value === "string" && value) field.select(value);
    else field.clear();
  }
}

function drawAnnotation(doc: PDFDocument, page: PDFPage, a: Annotation, font: PDFFont, images: Map<string, Awaited<ReturnType<PDFDocument["embedPng"]>>>, author: string) {
  const { x, y, w, h } = a.rect;
  switch (a.kind) {
    case "highlight":
      page.drawRectangle({ x, y, width: w, height: h, color: hexColor(a.color), opacity: 0.35, blendMode: BlendMode.Multiply });
      break;
    case "underline":
      page.drawLine({ start: { x, y: y + 1 }, end: { x: x + w, y: y + 1 }, thickness: Math.max(0.8, h * 0.08), color: hexColor(a.color) });
      break;
    case "text": {
      const lines = a.text.split("\n");
      lines.forEach((line, i) => {
        page.drawText(encodable(font, line), { x: x + 2, y: y + h - a.size * (i + 1), size: a.size, font, color: hexColor(a.color) });
      });
      break;
    }
    case "image": {
      const img = images.get(a.id);
      if (img) page.drawImage(img, { x, y, width: w, height: h });
      break;
    }
    case "note": {
      // A real comment (a /Text annotation): readers show it as a note icon.
      const annot = doc.context.obj({
        Type: "Annot",
        Subtype: "Text",
        Rect: [x, y + h - 20, x + 20, y + h],
        Contents: PDFHexString.fromText(a.text),
        T: PDFHexString.fromText(author),
        Name: "Comment",
        C: [1, 0.82, 0.2],
        F: 4,
        Open: false,
      });
      page.node.addAnnot(doc.context.register(annot));
      break;
    }
  }
}

/** Builds the edited PDF. sources[0] is the file that was opened. */
export async function buildPdf(sources: Uint8Array[], state: DocState, opts: BuildOptions = {}): Promise<Uint8Array> {
  if (!sources[0]) throw new BuildError("Nothing to save.");
  const doc = await load(sources[0], "This PDF");
  const wanted = opts.only ? state.pages.filter((p) => opts.only!.includes(p.id)) : state.pages;
  if (wanted.length === 0) throw new BuildError("Choose at least one page.");

  // Form values go into the original's fields.
  const names = Object.keys(state.fields);
  if (names.length > 0) {
    const form = doc.getForm();
    for (const name of names) {
      const field = form.getFieldMaybe(name);
      if (field && !field.isReadOnly()) fillField(field, state.fields[name]!);
    }
  }

  const original = doc.getPages();
  const others = new Map<number, PDFDocument>();
  const used = new Set<number>();
  const finalPages: { page: PDFPage; ref: (typeof wanted)[number] }[] = [];
  for (const ref of wanted) {
    let page: PDFPage;
    if (ref.src === 0 && !used.has(ref.index)) {
      const p = original[ref.index];
      if (!p) throw new BuildError("A page is missing from the original.");
      page = p;
      used.add(ref.index);
    } else {
      let src = ref.src === 0 ? doc : others.get(ref.src);
      if (!src) {
        const bytes = sources[ref.src];
        if (!bytes) throw new BuildError("A PDF pages were added from isn't available.");
        src = await load(bytes, "A PDF pages were added from");
        others.set(ref.src, src);
      }
      const [copy] = await doc.copyPages(src, [ref.index]);
      if (!copy) throw new BuildError("A page couldn't be copied.");
      page = copy;
    }
    finalPages.push({ page, ref });
  }

  // Form fields only on pages that are gone leave the form.
  const kept = new Set(finalPages.map((f) => f.page.ref.toString()));
  const dropped = new Set(original.filter((_, i) => !used.has(i)).map((p) => p.ref.toString()));
  if (dropped.size > 0) {
    const form = doc.getForm();
    for (const field of form.getFields()) {
      const widgets = field.acroField.getWidgets();
      const pages = widgets.map((w) => w.P()).filter((p): p is PDFRef => !!p).map((p) => p.toString());
      if (pages.length > 0 && pages.every((p) => dropped.has(p) && !kept.has(p))) form.acroForm.removeField(field.acroField);
    }
  }

  // The new page order.
  for (let i = doc.getPageCount() - 1; i >= 0; i--) doc.removePage(i);
  for (const { page, ref } of finalPages) {
    doc.addPage(page);
    if (ref.rotation) page.setRotation(degrees((page.getRotation().angle + ref.rotation) % 360));
  }

  // Markup.
  const marks = state.annotations.filter((a) => finalPages.some((f) => f.ref.id === a.page));
  if (marks.length > 0) {
    const font = await doc.embedFont(StandardFonts.Helvetica);
    const images = new Map<string, Awaited<ReturnType<PDFDocument["embedPng"]>>>();
    for (const a of marks) {
      if (a.kind !== "image") continue;
      const { bytes, png } = dataBytes(a.data);
      try {
        images.set(a.id, png ? await doc.embedPng(bytes) : await doc.embedJpg(bytes));
      } catch {
        throw new BuildError("An image couldn't be added.");
      }
    }
    for (const { page, ref } of finalPages) {
      for (const a of marks) if (a.page === ref.id) drawAnnotation(doc, page, a, font, images, opts.author ?? "");
    }
  }
  doc.setModificationDate(new Date());
  doc.setProducer("HardlineOS PDF editor (pdf-lib)");
  return doc.save({ useObjectStreams: true });
}
