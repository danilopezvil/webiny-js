import type { JwtPayload } from "jsonwebtoken";
import { JwtRejectedError } from "./errors.js";

export interface TimeClaimsOptions {
    /**
     * Allowed clock skew in seconds. Default: 30.
     */
    clockTolerance?: number;
    /**
     * Maximum allowed token lifetime in seconds (exp - iat). When set, tokens with longer
     * lifetimes are rejected. Used to enforce compliance policies that require short-lived
     * access tokens regardless of what the IdP issued.
     */
    maxLifetimeSeconds?: number;
    /**
     * Current time in seconds since epoch. Defaults to Date.now()/1000. Useful for tests.
     */
    now?: number;
}

const DEFAULT_CLOCK_TOLERANCE = 30;

export const validateTimeClaims = (payload: JwtPayload, options: TimeClaimsOptions = {}): void => {
    const tolerance = options.clockTolerance ?? DEFAULT_CLOCK_TOLERANCE;
    const now = options.now ?? Math.floor(Date.now() / 1000);

    if (typeof payload.exp !== "number") {
        throw new JwtRejectedError("missing_required_claim", "exp");
    }
    if (now > payload.exp + tolerance) {
        throw new JwtRejectedError("expired", `exp=${payload.exp} now=${now}`);
    }

    if (typeof payload.nbf === "number" && payload.nbf - tolerance > now) {
        throw new JwtRejectedError("not_yet_valid", `nbf=${payload.nbf} now=${now}`);
    }

    if (typeof payload.iat === "number" && payload.iat - tolerance > now) {
        throw new JwtRejectedError("issued_in_future", `iat=${payload.iat} now=${now}`);
    }

    if (
        options.maxLifetimeSeconds &&
        typeof payload.iat === "number" &&
        payload.exp - payload.iat > options.maxLifetimeSeconds
    ) {
        throw new JwtRejectedError(
            "lifetime_exceeded",
            `lifetime=${payload.exp - payload.iat}s max=${options.maxLifetimeSeconds}s`
        );
    }
};
