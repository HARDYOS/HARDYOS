import { describe, expect, it } from "vitest";
import { apply, initialHistory, isEdited, pageRanges, pdfNameProblem, redo, sourcePages, splitName, undo, versionName } from "./model";

const ids = (h: ReturnType<typeof initialHistory>) => h.present.pages.map((p) => p.id);

describe("page operations", () => {
  it("rotates, deletes, moves and inserts, each undoable", () => {
    let h = initialHistory(4);
    expect(ids(h)).toEqual(["s0p0", "s0p1", "s0p2", "s0p3"]);
    h = apply(h, { type: "rotate", ids: ["s0p1"], by: 90 });
    h = apply(h, { type: "rotate", ids: ["s0p1"], by: -90 });
    h = apply(h, { type: "rotate", ids: ["s0p1"], by: -90 });
    expect(h.present.pages[1]!.rotation).toBe(270);
    h = apply(h, { type: "delete", ids: ["s0p2"] });
    expect(ids(h)).toEqual(["s0p0", "s0p1", "s0p3"]);
    h = apply(h, { type: "move", ids: ["s0p3"], to: 0 });
    expect(ids(h)).toEqual(["s0p3", "s0p0", "s0p1"]);
    h = apply(h, { type: "insert", pages: sourcePages(1, 2), at: 1 });
    expect(ids(h)).toEqual(["s0p3", "s1p0", "s1p1", "s0p0", "s0p1"]);
    expect(isEdited(h.present, 4)).toBe(true);

    h = undo(h);
    expect(ids(h)).toEqual(["s0p3", "s0p0", "s0p1"]);
    h = undo(undo(h));
    expect(ids(h)).toEqual(["s0p0", "s0p1", "s0p2", "s0p3"]);
    h = redo(h);
    expect(ids(h)).toEqual(["s0p0", "s0p1", "s0p3"]);
    // A new change drops what could be redone.
    h = apply(h, { type: "rotate", ids: ["s0p0"], by: 180 });
    expect(h.future).toHaveLength(0);
    expect(redo(h)).toBe(h);
  });

  it("keeps at least one page and ignores no-ops", () => {
    let h = initialHistory(2);
    const before = h;
    h = apply(h, { type: "delete", ids: ["s0p0", "s0p1"] });
    expect(h).toBe(before);
    h = apply(h, { type: "move", ids: ["s0p0"], to: 0 });
    expect(h).toBe(before);
    expect(undo(h)).toBe(h);
    expect(isEdited(h.present, 2)).toBe(false);
  });

  it("moves several pages together and drops markup with deleted pages", () => {
    let h = initialHistory(5);
    h = apply(h, { type: "annotate", annotation: { id: "a1", page: "s0p4", kind: "note", rect: { x: 1, y: 1, w: 20, h: 20 }, text: "hi" } });
    h = apply(h, { type: "move", ids: ["s0p3", "s0p4"], to: 1 });
    expect(ids(h)).toEqual(["s0p0", "s0p3", "s0p4", "s0p1", "s0p2"]);
    h = apply(h, { type: "delete", ids: ["s0p4"] });
    expect(h.present.annotations).toHaveLength(0);
    // Markup on a page that isn't there is refused.
    const same = apply(h, { type: "annotate", annotation: { id: "a2", page: "nope", kind: "highlight", color: "#ff0", rect: { x: 0, y: 0, w: 1, h: 1 } } });
    expect(same).toBe(h);
  });

  it("records form values and markup changes", () => {
    let h = initialHistory(1);
    h = apply(h, { type: "field", name: "name", value: "Cade" });
    h = apply(h, { type: "field", name: "name", value: "Cade" });
    expect(h.past).toHaveLength(1);
    h = apply(h, { type: "annotate", annotation: { id: "t", page: "s0p0", kind: "text", text: "x", size: 12, color: "#000000", rect: { x: 0, y: 0, w: 50, h: 20 } } });
    h = apply(h, { type: "update", id: "t", patch: { rect: { x: 10, y: 10, w: 50, h: 20 } } });
    expect(h.present.annotations[0]!.rect.x).toBe(10);
    h = apply(h, { type: "unannotate", id: "t" });
    expect(h.present.annotations).toHaveLength(0);
    expect(undo(h).present.annotations).toHaveLength(1);
  });
});

describe("names", () => {
  it("saves as a new version beside the original", () => {
    expect(versionName("Contract.pdf", [])).toBe("Contract (edited).pdf");
    expect(versionName("Contract.PDF", ["contract (edited).pdf"])).toBe("Contract (edited 2).pdf");
    expect(splitName("a.pdf", [1, 2, 3, 5], [])).toBe("a (pages 1-3, 5).pdf");
    expect(splitName("a.pdf", [4], [])).toBe("a (page 4).pdf");
    expect(pageRanges([5, 1, 2])).toBe("1-2, 5");
  });

  it("keeps save-as names inside the folder", () => {
    for (const bad of ["../x.pdf", "a/b.pdf", "a\\b.pdf", "x.txt", "", ".hardyos-upload-1.pdf", "a\u0001.pdf", ".pdf", ".hidden.pdf"]) {
      expect(pdfNameProblem(bad), bad).not.toBeNull();
    }
    expect(pdfNameProblem("ok.pdf")).toBeNull();
    expect(pdfNameProblem("OK.pdf", ["ok.pdf"])).toMatch(/already/);
  });
});
