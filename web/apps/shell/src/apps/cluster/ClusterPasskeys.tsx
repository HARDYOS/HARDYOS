import type { ClusterPasskeys as View } from "@hardy/api-client";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, errorMessage, unwrap } from "../../api";
import { Alert, Badge, Button, Card, Field, TextInput } from "../../ui";

/** The card's lead: whether passkeys are shared and whether this server takes part. */
export function clusterPasskeysText(v: Pick<View, "base" | "ownBase" | "taking" | "quorate" | "passkeys" | "accounts">): string {
  if (!v.base) {
    return "Passkeys are each server's own. Share them under one base domain and a domain account's passkey works on every server whose desktop is under it.";
  }
  let s = `Domain accounts' passkeys are shared under ${v.base}: ${v.passkeys} passkeys of ${v.accounts} accounts.`;
  if (!v.taking) {
    s += v.ownBase
      ? ` This server's base domain is ${v.ownBase}, so its passkeys stay its own.`
      : " This server has no base domain (Remote Access or Hostnames), so it doesn't take part.";
  } else if (!v.quorate) {
    s += " This server can't reach the cluster right now: shared passkeys don't work here until it can.";
  }
  return s;
}

/**
 * Cluster › Servers › Passkeys (decisions 550-559): the base domain
 * domain accounts' passkeys are shared under. Each server whose own base
 * domain is that one takes part with its desktop name; local accounts'
 * passkeys always stay on their server.
 */
export function ClusterPasskeys() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["cluster", "passkeys"], queryFn: () => unwrap(api.GET("/cluster/passkeys")) });
  const [base, setBase] = useState<string | null>(null);
  const [confirm, setConfirm] = useState("");
  const set = useMutation({
    mutationFn: (b: string) => unwrap(api.PUT("/cluster/passkeys", { body: { base: b, confirm } })),
    onSuccess: (data) => {
      qc.setQueryData(["cluster", "passkeys"], data);
      setBase(null);
      setConfirm("");
    },
  });
  const v = q.data;
  const value = base ?? v?.base ?? v?.ownBase ?? "";
  const losing = !!v && v.passkeys > 0 && value.trim().toLowerCase() !== v.base;
  return (
    <Card title="Passkeys">
      <div className="stack">
        {q.error && <Alert tone="bad">{errorMessage(q.error)}</Alert>}
        {v && (
          <>
            <p className="small muted" style={{ margin: 0 }}>
              {clusterPasskeysText(v)}
            </p>
            {v.members.length > 0 && (
              <ul className="small" aria-label="Servers sharing passkeys" style={{ margin: 0 }}>
                {v.members.map((m) => (
                  <li key={m.node}>
                    {m.name} <Badge tone="accent">{m.host}</Badge>
                  </li>
                ))}
              </ul>
            )}
            <Field label="Shared base domain" hint="Empty: each server keeps its own passkeys">
              {(id) => <TextInput id={id} value={value} onChange={(e) => setBase(e.target.value)} placeholder="home.example.net" />}
            </Field>
            {losing && (
              <>
                <Alert tone="warn">
                  The {v.passkeys} shared passkeys stop working on every server. People sign in with their authenticator app, recovery codes or
                  password and add them again.
                </Alert>
                <Field label={`Type ${v.base} to confirm`}>{(id) => <TextInput id={id} value={confirm} onChange={(e) => setConfirm(e.target.value)} />}</Field>
              </>
            )}
            {set.error && <Alert tone="bad">{errorMessage(set.error)}</Alert>}
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <Button
                variant="primary"
                busy={set.isPending}
                disabled={value.trim().toLowerCase() === v.base || (losing && confirm.trim().toLowerCase() !== v.base)}
                onClick={() => set.mutate(value.trim().toLowerCase())}
              >
                {value.trim() ? "Share passkeys" : "Stop sharing"}
              </Button>
            </div>
          </>
        )}
      </div>
    </Card>
  );
}
