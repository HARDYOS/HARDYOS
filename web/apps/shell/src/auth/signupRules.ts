/** Client-side checks for "Request an account", the same rules hardyd
 *  applies (daemon/internal/signup): they only help people fill the form
 *  in; hardyd decides. */

export const USERNAME_RE = /^[a-z][a-z0-9._-]{1,19}$/;

/** Why a username can't be asked for, or null. */
export function usernameProblem(name: string): string | null {
  const n = name.trim().toLowerCase();
  if (n === "") return null;
  if (!USERNAME_RE.test(n) || n.endsWith(".") || n.includes("..")) {
    return "2-20 characters: lower-case letters, digits, '.', '-' or '_', starting with a letter";
  }
  return null;
}

/** Why a password won't do, or null. */
export function passwordProblem(pw: string, username: string): string | null {
  if (pw === "") return null;
  if ([...pw].length < 10) return "At least 10 characters";
  if (pw.length > 256) return "At most 256 characters";
  const classes = [/\p{Ll}/u, /\p{Lu}/u, /\p{Nd}/u, /[^\p{Ll}\p{Lu}\p{Nd}]/u].filter((re) => re.test(pw)).length;
  if (classes < 3) return "Use three of: lower-case letters, upper-case letters, digits, symbols";
  const u = username.trim().toLowerCase();
  if (u.length >= 3 && pw.toLowerCase().includes(u)) return "The password can't contain the username";
  return null;
}

/** Why a contact address won't do, or null ("" is fine: it's optional). */
export function emailProblem(email: string): string | null {
  const e = email.trim();
  if (e === "") return null;
  if (e.length > 254 || !/^[^\s@<>,;"]+@[^\s@<>,;"]+\.[^\s@<>,;"]+$/.test(e)) return "That isn't an e-mail address";
  return null;
}

/** What a failed request says to the person. */
export function signupErrorText(code: string, message: string): string {
  switch (code) {
    case "name_unavailable":
      return "That username can't be used. Please choose another.";
    case "rate_limited":
      return message || "Too many requests from here. Please try again later.";
    case "signup_full":
    case "signup_addr_full":
      return message;
    case "form_expired":
      return "The form is out of date. Reload the page and try again.";
    case "signup_off":
      return "Account requests aren't open here. Ask the family's administrator for an account.";
  }
  return message;
}
