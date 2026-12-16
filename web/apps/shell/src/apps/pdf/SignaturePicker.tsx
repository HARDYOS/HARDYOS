import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { errorMessage } from "../../api";
import { Alert, Button, Field, Loading, TextInput } from "../../ui";
import { Dialog } from "../../ui/Dialog";
import { TrashIcon } from "../../icons";
import { type PdfSavedSignature, deleteSignature, saveSignature, signatureImageUrl, signaturesKey, useSavedSignatures } from "./pdfApi";

/** The signature to place: one of the person's saved ones, or a PNG made now. */
export type ChosenSignature = { kind: "saved"; id: number; name: string } | { kind: "image"; data: string; name: string };

type Tab = "saved" | "draw" | "type" | "upload";

const INK = "#1b2a4a";

/** Crops transparent margins and returns a PNG data URL (null when empty). */
export function trimmedPng(canvas: HTMLCanvasElement): string | null {
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  const { width, height } = canvas;
  const data = ctx.getImageData(0, 0, width, height).data;
  let x0 = width,
    y0 = height,
    x1 = -1,
    y1 = -1;
  for (let y = 0; y < height; y++)
    for (let x = 0; x < width; x++)
      if (data[(y * width + x) * 4 + 3]! > 8) {
        if (x < x0) x0 = x;
        if (x > x1) x1 = x;
        if (y < y0) y0 = y;
        if (y > y1) y1 = y;
      }
  if (x1 < 0) return null;
  const pad = 6;
  x0 = Math.max(0, x0 - pad);
  y0 = Math.max(0, y0 - pad);
  x1 = Math.min(width - 1, x1 + pad);
  y1 = Math.min(height - 1, y1 + pad);
  const out = document.createElement("canvas");
  out.width = x1 - x0 + 1;
  out.height = y1 - y0 + 1;
  out.getContext("2d")?.drawImage(canvas, x0, y0, out.width, out.height, 0, 0, out.width, out.height);
  return out.toDataURL("image/png");
}

function DrawPad({ onChange }: { onChange: (png: string | null) => void }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const drawing = useRef<{ x: number; y: number } | null>(null);
  const clear = () => {
    const c = ref.current;
    c?.getContext("2d")?.clearRect(0, 0, c.width, c.height);
    onChange(null);
  };
  const point = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const c = ref.current!;
    const r = c.getBoundingClientRect();
    return { x: ((e.clientX - r.left) / r.width) * c.width, y: ((e.clientY - r.top) / r.height) * c.height };
  };
  return (
    <div className="pdf-pad">
      <canvas
        ref={ref}
        width={720}
        height={240}
        className="pdf-pad__canvas"
        aria-label="Draw your signature here"
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture(e.pointerId);
          drawing.current = point(e);
        }}
        onPointerMove={(e) => {
          const from = drawing.current;
          const ctx = ref.current?.getContext("2d");
          if (!from || !ctx) return;
          const to = point(e);
          ctx.strokeStyle = INK;
          ctx.lineWidth = 4;
          ctx.lineCap = "round";
          ctx.lineJoin = "round";
          ctx.beginPath();
          ctx.moveTo(from.x, from.y);
          ctx.lineTo(to.x, to.y);
          ctx.stroke();
          drawing.current = to;
        }}
        onPointerUp={() => {
          drawing.current = null;
          if (ref.current) onChange(trimmedPng(ref.current));
        }}
      />
      <div className="pdf-pad__line" aria-hidden />
      <button type="button" className="link-button small" onClick={clear}>
        Clear
      </button>
    </div>
  );
}

function typedPng(text: string): string | null {
  const c = document.createElement("canvas");
  c.width = 900;
  c.height = 220;
  const ctx = c.getContext("2d");
  if (!ctx || !text.trim()) return null;
  ctx.fillStyle = INK;
  ctx.font = "italic 600 96px 'Plus Jakarta Sans', 'Segoe Script', 'Brush Script MT', cursive";
  ctx.textBaseline = "middle";
  ctx.fillText(text.trim(), 20, 110, 860);
  return trimmedPng(c);
}

/** Any image the browser can show, as a PNG no bigger than 1200 px. */
function toPng(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      const f = Math.min(1, 1200 / Math.max(img.width, img.height));
      const c = document.createElement("canvas");
      c.width = Math.max(1, Math.round(img.width * f));
      c.height = Math.max(1, Math.round(img.height * f));
      c.getContext("2d")?.drawImage(img, 0, 0, c.width, c.height);
      URL.revokeObjectURL(url);
      resolve(c.toDataURL("image/png"));
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error("That image couldn't be read."));
    };
    img.src = url;
  });
}

export function SignaturePicker({ defaultName, onPick, onClose }: { defaultName: string; onPick: (s: ChosenSignature) => void; onClose: () => void }) {
  const saved = useSavedSignatures();
  const qc = useQueryClient();
  const [tab, setTab] = useState<Tab>("draw");
  const [png, setPng] = useState<string | null>(null);
  const [typed, setTyped] = useState(defaultName);
  const [keep, setKeep] = useState(true);
  const [name, setName] = useState("My signature");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (saved.data && saved.data.length > 0) setTab((t) => (t === "draw" ? "saved" : t));
  }, [saved.data]);
  useEffect(() => {
    if (tab === "type") setPng(typedPng(typed));
  }, [tab, typed]);

  async function useNew() {
    if (!png) return;
    setBusy(true);
    setError(null);
    try {
      if (keep) {
        const kind = tab === "type" ? "typed" : tab === "upload" ? "image" : "drawn";
        const s = await saveSignature(name.trim() || "My signature", kind, png);
        await qc.invalidateQueries({ queryKey: signaturesKey });
        onPick({ kind: "saved", id: s.id, name: s.name });
      } else onPick({ kind: "image", data: png, name: "Signature" });
      onClose();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  async function remove(s: PdfSavedSignature) {
    try {
      await deleteSignature(s.id);
      await qc.invalidateQueries({ queryKey: signaturesKey });
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  const tabs: { id: Tab; label: string }[] = [
    { id: "saved", label: "Saved" },
    { id: "draw", label: "Draw" },
    { id: "type", label: "Type" },
    { id: "upload", label: "Upload" },
  ];

  return (
    <Dialog
      title="Choose a signature"
      description="Your saved signatures are private to you and kept on this server."
      onClose={onClose}
      width={620}
      footer={
        tab === "saved" ? (
          <Button onClick={onClose}>Cancel</Button>
        ) : (
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" busy={busy} disabled={!png} onClick={useNew}>
              Use this signature
            </Button>
          </>
        )
      }
    >
      <div className="stack">
        <div className="pdf-tabs" role="tablist" aria-label="Signature source">
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              className={`pdf-tab ${tab === t.id ? "is-active" : ""}`}
              onClick={() => {
                setTab(t.id);
                setPng(null);
              }}
            >
              {t.label}
            </button>
          ))}
        </div>
        {tab === "saved" &&
          (saved.isPending ? (
            <Loading />
          ) : saved.isError ? (
            <Alert tone="bad">{errorMessage(saved.error)}</Alert>
          ) : saved.data.length === 0 ? (
            <p className="small muted">No saved signatures yet. Draw, type or upload one.</p>
          ) : (
            <div className="pdf-sigs" role="list">
              {saved.data.map((s) => (
                <div key={s.id} role="listitem" className="pdf-sig">
                  <button type="button" className="pdf-sig__use" onClick={() => (onPick({ kind: "saved", id: s.id, name: s.name }), onClose())}>
                    <img src={signatureImageUrl(s.id)} alt={s.name} />
                    <span className="small">{s.name}</span>
                  </button>
                  <button type="button" className="icon-btn" aria-label={`Remove ${s.name}`} title="Remove" onClick={() => void remove(s)}>
                    <TrashIcon size={14} />
                  </button>
                </div>
              ))}
            </div>
          ))}
        {tab === "draw" && <DrawPad onChange={setPng} />}
        {tab === "type" && (
          <>
            <Field label="Your name as it should appear">{(id) => <TextInput id={id} value={typed} onChange={(e) => setTyped(e.target.value)} maxLength={60} />}</Field>
            {png && <img className="pdf-sig__preview" src={png} alt="Typed signature preview" />}
          </>
        )}
        {tab === "upload" && (
          <>
            <Field label="A picture of your signature (PNG or JPEG)">
              {(id) => (
                <input
                  id={id}
                  type="file"
                  accept="image/png,image/jpeg"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) toPng(f).then(setPng, (err: Error) => setError(err.message));
                  }}
                />
              )}
            </Field>
            {png && <img className="pdf-sig__preview" src={png} alt="Uploaded signature preview" />}
          </>
        )}
        {tab !== "saved" && (
          <div className="pdf-keep">
            <label className="row small">
              <input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} /> Save it for next time
            </label>
            {keep && <TextInput aria-label="Signature name" value={name} onChange={(e) => setName(e.target.value)} maxLength={60} />}
          </div>
        )}
        {error && <Alert tone="bad">{error}</Alert>}
      </div>
    </Dialog>
  );
}
