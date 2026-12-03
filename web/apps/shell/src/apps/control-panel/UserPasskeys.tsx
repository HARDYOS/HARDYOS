import type { Passkey, User } from "@hardy/api-client";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, unwrap } from "../../api";
import { PasskeyScope } from "../../auth/Passkeys";
import { passkeyKind, passkeyUsedText } from "../../auth/twoFactorRules";
import { dateTime, relativeTime } from "../../format";
import { KeyIcon, TrashIcon } from "../../icons";
import { Alert, Badge, Button, ErrorBox, IconButton, Loading } from "../../ui";
import { ConfirmDialog, Dialog } from "../../ui/Dialog";
import { toast } from "../../ui/toasts";

/** What removing passkeys does, for the confirmation. */
export function removePasskeysText(user: Pick<User, "username" | "role" | "twoFactor">, one: Passkey | "all", count: number, shared = false): string {
  let what = one === "all" ? `all ${count} passkeys of ${user.username}` : `the passkey “${one.name}” of ${user.username}`;
  if (shared) what += " from every server of the cluster";
  const left = one === "all" ? 0 : count - 1;
  let after = "";
  if (left === 0 && !user.twoFactor?.enabled) {
    after =
      user.role === "admin"
        ? " They have no other second factor, so they must set one up at their next sign-in."
        : " They have no other second factor, so two-factor sign-in turns off for them.";
  }
  return `This removes ${what} and signs them out everywhere (apps too).${after} It's recorded in the audit log.`;
}

/**
 * Users & Groups › Passkeys: an administrator sees an account's passkeys
 * and removes one or all of them (a lost phone or key), with the username
 * typed to confirm; audited, and the person is signed out everywhere
 * (decision 546).
 */
export function UserPasskeysDialog({ user, onClose }: { user: User; onClose: () => void }) {
  const qc = useQueryClient();
  const key = ["user-passkeys", user.id];
  const list = useQuery({ queryKey: key, queryFn: () => unwrap(api.GET("/users/{id}/passkeys", { params: { path: { id: user.id } } })) });
  const [removing, setRemoving] = useState<Passkey | "all" | null>(null);
  const count = list.data?.length ?? 0;

  if (removing) {
    return (
      <ConfirmDialog
        title={removing === "all" ? `Remove all passkeys of ${user.username}?` : `Remove ${removing.name}?`}
        confirmLabel="Remove"
        typeToConfirm={user.username}
        onClose={() => setRemoving(null)}
        onConfirm={async () => {
          await unwrap(
            api.POST("/users/{id}/passkeys/remove", {
              params: { path: { id: user.id } },
              body: { confirm: user.username, passkeyId: removing === "all" ? undefined : removing.id },
            }),
          );
          await qc.invalidateQueries({ queryKey: key });
          await qc.invalidateQueries({ queryKey: ["users"] });
          toast("success", "Passkeys removed", `${user.username} was signed out everywhere.`);
          setRemoving(null);
        }}
      >
        <p>
          {removePasskeysText(
            user,
            removing,
            count,
            removing === "all" ? (list.data ?? []).some((p) => p.scope === "cluster") : removing.scope === "cluster",
          )}
        </p>
      </ConfirmDialog>
    );
  }

  return (
    <Dialog
      title={`Passkeys of ${user.username}`}
      description="Passkeys and security keys this account signs in with. Remove one when it's lost; the person can add a new one themselves."
      onClose={onClose}
      width={560}
      footer={
        <>
          {count > 1 && (
            <Button variant="danger" onClick={() => setRemoving("all")}>
              Remove all
            </Button>
          )}
          <Button variant="primary" onClick={onClose}>
            Done
          </Button>
        </>
      }
    >
      {list.isPending ? (
        <Loading />
      ) : list.isError ? (
        <ErrorBox error={list.error} onRetry={() => list.refetch()} />
      ) : list.data.length === 0 ? (
        <Alert tone="info">{user.displayName || user.username} has no passkeys.</Alert>
      ) : (
        <ul className="tfa-applist" aria-label={`Passkeys of ${user.username}`}>
          {list.data.map((p) => (
            <li key={p.id}>
              <KeyIcon size={16} />
              <div>
                <strong>{p.name}</strong> {p.passwordless && <Badge tone="good">Without password</Badge>}{" "}
                {p.cloneWarningAt && <Badge tone="bad">May have been copied</Badge>}
                <PasskeyScope p={p} />
                <span className="cell-sub">
                  {passkeyKind(p)} · <span title={dateTime(p.createdAt)}>added {relativeTime(p.createdAt)}</span> · {passkeyUsedText(p)}
                </span>
              </div>
              <IconButton label={`Remove ${p.name}`} onClick={() => setRemoving(p)}>
                <TrashIcon size={16} />
              </IconButton>
            </li>
          ))}
        </ul>
      )}
    </Dialog>
  );
}
