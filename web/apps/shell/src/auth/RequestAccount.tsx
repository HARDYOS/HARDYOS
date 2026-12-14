import { useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { ApiFailure, api, errorMessage, unwrap } from "../api";
import { Alert, Button, Field, TextInput } from "../ui";
import { emailProblem, passwordProblem, signupErrorText, usernameProblem } from "./signupRules";

/** Whether the sign-in page offers "Request an account" here (decision 590). */
export function useSignupForm(enabled = true) {
  return useQuery({ enabled, queryKey: ["signup-form"], queryFn: () => unwrap(api.GET("/signup")), staleTime: 5 * 60_000, retry: false });
}

/** "Request an account": a pending request for an administrator to
 *  approve. Nothing can sign in until then. */
export function RequestAccount({ onBack }: { onBack: () => void }) {
  // A fresh form token each time the form opens (it records when).
  const form = useQuery({ queryKey: ["signup-form", "open"], queryFn: () => unwrap(api.GET("/signup")), staleTime: Infinity, gcTime: 0, retry: false });
  const [displayName, setDisplayName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [email, setEmail] = useState("");
  const [note, setNote] = useState("");
  const [website, setWebsite] = useState(""); // the honeypot: people never see it
  const send = useMutation({
    mutationFn: () =>
      unwrap(
        api.POST("/signup", {
          body: { displayName, username: username.trim().toLowerCase(), password, email: email.trim(), note, formToken: form.data?.formToken ?? "", website },
        }),
      ),
    onSettled: () => {
      setPassword("");
      setConfirm("");
    },
  });
  const nameErr = usernameProblem(username);
  const pwErr = passwordProblem(password, username);
  const mismatch = confirm.length > 0 && confirm !== password;
  const mailErr = emailProblem(email);
  const ready = displayName.trim() !== "" && username !== "" && password !== "" && !nameErr && !pwErr && !mismatch && confirm === password && !mailErr;

  if (send.data) {
    return (
      <div className="lock-card glass lock-card--wide" role="status" aria-label="Request sent">
        <div className="lock-card__heading">
          <h1>Request sent</h1>
          <p>{send.data.message}</p>
        </div>
        <p className="small muted" style={{ margin: 0 }}>
          When it's approved, sign in with the username and password you chose. You'll set up two-factor sign-in (an authenticator app or a passkey) the
          first time.
        </p>
        <Button variant="primary" className="btn--block btn--lg" onClick={onBack}>
          Back to sign-in
        </Button>
      </div>
    );
  }
  if (form.data && !form.data.offered) {
    return (
      <div className="lock-card glass" aria-label="Request an account">
        <div className="lock-card__heading">
          <h1>Request an account</h1>
          <p>Account requests aren't open here. Ask the family's administrator for an account.</p>
        </div>
        <Button className="btn--block" onClick={onBack}>
          Back to sign-in
        </Button>
      </div>
    );
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    if (ready && form.data?.formToken) send.mutate();
  }

  return (
    <form className="lock-card glass lock-card--wide" onSubmit={submit} aria-label="Request an account">
      <div className="lock-card__heading">
        <h1>Request an account</h1>
        <p>An administrator looks at every request. You can sign in once yours is approved.</p>
      </div>
      <Field label="Your name">
        {(id) => <TextInput id={id} value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={64} autoComplete="name" required />}
      </Field>
      <Field label="Username" error={nameErr} hint={nameErr ? undefined : "Lower-case letters, digits, dots, dashes; 2-20 characters"}>
        {(id) => (
          <TextInput
            id={id}
            value={username}
            onChange={(e) => setUsername(e.target.value.toLowerCase())}
            maxLength={20}
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
          />
        )}
      </Field>
      <Field label="Password" error={pwErr} hint={pwErr ? undefined : "At least 10 characters, with three of: lower case, upper case, digits, symbols"}>
        {(id) => <TextInput id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required />}
      </Field>
      <Field label="Repeat password" error={mismatch ? "Passwords don't match" : null}>
        {(id) => <TextInput id={id} type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required />}
      </Field>
      <Field label="E-mail (optional)" error={mailErr} hint={mailErr ? undefined : "Only to tell you when your request is decided"}>
        {(id) => <TextInput id={id} type="email" value={email} onChange={(e) => setEmail(e.target.value)} maxLength={254} autoComplete="email" />}
      </Field>
      <Field label="Note to the administrator (optional)">
        {(id) => <textarea id={id} className="input" rows={3} maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />}
      </Field>
      {/* A field for robots: hidden from people and screen readers. */}
      <div aria-hidden="true" style={{ position: "absolute", left: -10000, top: "auto", width: 1, height: 1, overflow: "hidden" }}>
        <label>
          Website
          <input name="website" tabIndex={-1} autoComplete="off" value={website} onChange={(e) => setWebsite(e.target.value)} />
        </label>
      </div>
      {form.error != null && <Alert tone="bad">{errorMessage(form.error)}</Alert>}
      {send.error != null && (
        <Alert tone="bad">{send.error instanceof ApiFailure ? signupErrorText(send.error.code, send.error.message) : errorMessage(send.error)}</Alert>
      )}
      <Button type="submit" variant="primary" className="btn--block btn--lg" busy={send.isPending} disabled={!ready || !form.data?.formToken}>
        Send request
      </Button>
      <Button onClick={onBack}>Back to sign-in</Button>
    </form>
  );
}
