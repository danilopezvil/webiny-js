import { describe, it, expect } from "vitest";
import { hasAuthMethod, requireAuthMethods } from "../requireAuthMethods.js";

describe("hasAuthMethod", () => {
    it("returns true when the requested method is present", () => {
        expect(hasAuthMethod({ amr: ["pwd", "mfa"] }, "mfa")).toBe(true);
    });

    it("returns true when at least one method in the list matches", () => {
        expect(hasAuthMethod({ amr: ["pwd"] }, ["mfa", "pwd"])).toBe(true);
    });

    it("returns false when none of the requested methods match", () => {
        expect(hasAuthMethod({ amr: ["pwd"] }, "mfa")).toBe(false);
    });

    it("returns false when amr is missing", () => {
        expect(hasAuthMethod({}, "mfa")).toBe(false);
    });

    it("returns false when amr is empty", () => {
        expect(hasAuthMethod({ amr: [] }, "mfa")).toBe(false);
    });
});

describe("requireAuthMethods", () => {
    it("does not throw when method is present", () => {
        expect(() => requireAuthMethods({ amr: ["mfa", "pwd"] }, "mfa")).not.toThrow();
    });

    it("throws when no required method is present", () => {
        expect(() => requireAuthMethods({ amr: ["pwd"] }, "mfa")).toThrow(
            /required authentication methods/
        );
    });

    it("throws with the list of required methods in the message", () => {
        expect(() => requireAuthMethods({ amr: ["pwd"] }, ["hwk", "mfa"])).toThrow(/hwk, mfa/);
    });
});
