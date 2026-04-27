import { describe, it, expect } from "vitest";
import { validateTimeClaims } from "../validateTimeClaims.js";
import { JwtRejectedError } from "../errors.js";

const NOW = 1_700_000_000;

describe("validateTimeClaims", () => {
    it("accepts a token whose exp is in the future", () => {
        expect(() =>
            validateTimeClaims({ exp: NOW + 60, iat: NOW - 60 }, { now: NOW })
        ).not.toThrow();
    });

    it("rejects a token without exp claim", () => {
        expect(() => validateTimeClaims({}, { now: NOW })).toThrowError(JwtRejectedError);
    });

    it("rejects an expired token", () => {
        try {
            validateTimeClaims({ exp: NOW - 100 }, { now: NOW });
            expect.fail("expected to throw");
        } catch (err) {
            expect(err).toBeInstanceOf(JwtRejectedError);
            expect((err as JwtRejectedError).reason).toBe("expired");
        }
    });

    it("accepts a token expired within clock tolerance", () => {
        expect(() =>
            validateTimeClaims({ exp: NOW - 10 }, { now: NOW, clockTolerance: 30 })
        ).not.toThrow();
    });

    it("rejects a token whose nbf is in the future beyond tolerance", () => {
        try {
            validateTimeClaims({ exp: NOW + 1000, nbf: NOW + 100 }, { now: NOW });
            expect.fail("expected to throw");
        } catch (err) {
            expect((err as JwtRejectedError).reason).toBe("not_yet_valid");
        }
    });

    it("rejects a token with iat in the future beyond tolerance", () => {
        try {
            validateTimeClaims({ exp: NOW + 1000, iat: NOW + 100 }, { now: NOW });
            expect.fail("expected to throw");
        } catch (err) {
            expect((err as JwtRejectedError).reason).toBe("issued_in_future");
        }
    });

    it("rejects a token whose lifetime exceeds the configured max", () => {
        try {
            validateTimeClaims(
                { exp: NOW + 7200, iat: NOW },
                { now: NOW, maxLifetimeSeconds: 3600 }
            );
            expect.fail("expected to throw");
        } catch (err) {
            expect((err as JwtRejectedError).reason).toBe("lifetime_exceeded");
        }
    });

    it("does not check lifetime when iat is missing", () => {
        expect(() =>
            validateTimeClaims({ exp: NOW + 7200 }, { now: NOW, maxLifetimeSeconds: 3600 })
        ).not.toThrow();
    });
});
