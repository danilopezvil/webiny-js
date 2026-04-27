import { describe, it, expect } from "vitest";
import { isApiKeyExpired } from "../isApiKeyExpired.js";

const NOW = new Date("2026-04-27T12:00:00Z");

describe("isApiKeyExpired", () => {
    it("returns false when expiresAt is undefined", () => {
        expect(isApiKeyExpired({}, NOW)).toBe(false);
    });

    it("returns false when expiresAt is null", () => {
        expect(isApiKeyExpired({ expiresAt: null }, NOW)).toBe(false);
    });

    it("returns false when expiresAt is in the future", () => {
        expect(isApiKeyExpired({ expiresAt: "2026-04-27T13:00:00Z" }, NOW)).toBe(false);
    });

    it("returns true when expiresAt is in the past", () => {
        expect(isApiKeyExpired({ expiresAt: "2026-04-27T11:00:00Z" }, NOW)).toBe(true);
    });

    it("returns true when expiresAt equals now (boundary)", () => {
        expect(isApiKeyExpired({ expiresAt: "2026-04-27T12:00:00Z" }, NOW)).toBe(true);
    });

    it("treats unparseable dates as never-expiring (defensive)", () => {
        expect(isApiKeyExpired({ expiresAt: "not-a-date" }, NOW)).toBe(false);
    });
});
