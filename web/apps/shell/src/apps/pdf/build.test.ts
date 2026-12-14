import { PDFDict, PDFDocument, PDFName, StandardFonts, degrees } from "pdf-lib";
import { describe, expect, it } from "vitest";
import { buildPdf } from "./build";
import { apply, initialHistory, sourcePages } from "./model";

// Pages are told apart by their width (100 + 10 × their number).
async function makePdf(pages: number, base: number, form = false): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  for (let i = 0; i < pages; i++) {
    const p = doc.addPage([base + 10 * i, 400]);
    p.drawText(`page ${i + 1}`, { x: 10, y: 380, size: 10, font });
  }
  if (form) {
    const f = doc.getForm();
    const name = f.createTextField("name");
    name.addToPage(doc.getPage(0), { x: 10, y: 300, width: 80, height: 20 });
    const agree = f.createCheckBox("agree");
    agree.addToPage(doc.getPage(0), { x: 10, y: 260, width: 15, height: 15 });
    const color = f.createDropdown("color");
    color.addOptions(["red", "green"]);
    color.addToPage(doc.getPage(0), { x: 10, y: 220, width: 80, height: 20 });
    const gone = f.createTextField("onPage3");
    gone.addToPage(doc.getPage(2), { x: 10, y: 300, width: 80, height: 20 });
  }
  return doc.save();
}

const widths = (d: PDFDocument) => d.getPages().map((p) => Math.round(p.getWidth()));

describe("buildPdf", () => {
  it("reorders, rotates, deletes, merges, fills the form and draws markup", async () => {
    const main = await makePdf(3, 100, true);
    const other = await makePdf(2, 500);
    let h = initialHistory(3);
    h = apply(h, { type: "delete", ids: ["s0p2"] });
    h = apply(h, { type: "rotate", ids: ["s0p0"], by: 90 });
    h = apply(h, { type: "insert", pages: sourcePages(1, 2), at: 1 });
    h = apply(h, { type: "move", ids: ["s0p1"], to: 0 });
    h = apply(h, { type: "field", name: "name", value: "Cade Hardy" });
    h = apply(h, { type: "field", name: "agree", value: true });
    h = apply(h, { type: "field", name: "color", value: "green" });
    h = apply(h, { type: "annotate", annotation: { id: "hl", page: "s0p0", kind: "highlight", color: "#ffe14d", rect: { x: 5, y: 370, w: 60, h: 14 } } });
    h = apply(h, { type: "annotate", annotation: { id: "tx", page: "s1p1", kind: "text", text: "Approved – ✓\nsecond line", size: 12, color: "#1b2a4a", rect: { x: 20, y: 100, w: 150, h: 40 } } });
    h = apply(h, { type: "annotate", annotation: { id: "nt", page: "s0p1", kind: "note", text: "Check this clause", rect: { x: 50, y: 50, w: 20, h: 20 } } });
    const png =
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
    h = apply(h, { type: "annotate", annotation: { id: "im", page: "s1p0", kind: "image", data: png, rect: { x: 10, y: 10, w: 40, h: 40 } } });

    const out = await buildPdf([main, other], h.present, { author: "Cade" });
    const doc = await PDFDocument.load(out);
    // page 2 of the original, page 1 (turned), then the other PDF's two pages.
    expect(widths(doc)).toEqual([110, 100, 500, 510]);
    expect(doc.getPage(1).getRotation().angle).toBe(90);
    expect(doc.getPage(0).getRotation().angle).toBe(0);
    const form = doc.getForm();
    expect(form.getTextField("name").getText()).toBe("Cade Hardy");
    expect(form.getCheckBox("agree").isChecked()).toBe(true);
    expect(form.getDropdown("color").getSelected()).toEqual(["green"]);
    // The field that was only on the deleted page left the form.
    expect(form.getFieldMaybe("onPage3")).toBeUndefined();
    // The note is a real comment on what is now page 1.
    const annots = doc.getPage(0).node.Annots();
    const kinds = (annots?.asArray() ?? []).map((r) => String(doc.context.lookup(r, PDFDict).get(PDFName.of("Subtype"))));
    expect(kinds).toContain("/Text");
  });

  it("splits selected pages into a new document", async () => {
    const main = await makePdf(4, 100);
    const h = initialHistory(4);
    const out = await buildPdf([main], h.present, { only: ["s0p1", "s0p3"] });
    expect(widths(await PDFDocument.load(out))).toEqual([110, 130]);
    await expect(buildPdf([main], h.present, { only: [] })).rejects.toThrow(/at least one page/);
  });

  it("keeps a page the source already turned", async () => {
    const doc = await PDFDocument.create();
    doc.addPage([100, 200]).setRotation(degrees(90));
    const src = await doc.save();
    let h = initialHistory(1);
    h = apply(h, { type: "rotate", ids: ["s0p0"], by: 180 });
    const out = await PDFDocument.load(await buildPdf([src], h.present));
    expect(out.getPage(0).getRotation().angle).toBe(270);
  });

  it("refuses what isn't a PDF", async () => {
    await expect(buildPdf([new TextEncoder().encode("hello")], initialHistory(1).present)).rejects.toThrow(/couldn't be read/);
  });
});
