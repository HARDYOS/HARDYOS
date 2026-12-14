import { describe, expect, it } from "vitest";
import { emailProblem, passwordProblem, signupErrorText, usernameProblem } from "./signupRules";

describe("account request rules", () => {
  it("checks usernames like hardyd", () => {
    for (const ok of ["alice", "emma.r", "liam_2", "Zoe-K"]) expect(usernameProblem(ok)).toBeNull();
    for (const bad of ["a", "1abc", "alice.", "al..ice", "way-too-long-username-here", "al ice"]) expect(usernameProblem(bad)).not.toBeNull();
    expect(usernameProblem("")).toBeNull();
  });

  it("checks passwords against both policies", () => {
    expect(passwordProblem("Family-Photos-2026", "alice")).toBeNull();
    expect(passwordProblem("Short1!", "alice")).toMatch(/10/);
    expect(passwordProblem("alllowercaseletters", "alice")).toMatch(/three/);
    expect(passwordProblem("Alice-in-Wonderland-1", "alice")).toMatch(/username/);
  });

  it("checks the optional address", () => {
    expect(emailProblem("")).toBeNull();
    expect(emailProblem("alice@example.com")).toBeNull();
    expect(emailProblem("Alice <a@b.com>")).not.toBeNull();
    expect(emailProblem("a@b")).not.toBeNull();
  });

  it("says the same for every unusable name", () => {
    expect(signupErrorText("name_unavailable", "anything")).toBe("That username can't be used. Please choose another.");
    expect(signupErrorText("signup_full", "busy")).toBe("busy");
  });
});
