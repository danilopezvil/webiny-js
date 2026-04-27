import jwt from "jsonwebtoken";
import { exportSPKI, importJWK, type JWK } from "jose";
import { JwtRejectedError } from "~/idp/errors.js";

export type Jwk = JWK;

export type Jwt = {
    header: jwt.JwtHeader;
    payload: jwt.JwtPayload;
};

/**
 * Algorithms accepted by Webiny when verifying OIDC tokens. Asymmetric only — never accept HS256
 * for tokens whose signing key comes from a JWKS endpoint, otherwise an attacker can forge tokens
 * by passing the public key as a shared secret (RS256→HS256 confusion attack).
 *
 * Note: We accept ES256 as well so callers using EC-based JWKs are not blocked. To restrict
 * further (e.g. RS256 only) pass `algorithms: ["RS256"]` explicitly.
 */
export const DEFAULT_ALLOWED_ALGORITHMS: jwt.Algorithm[] = ["RS256", "RS384", "RS512", "ES256"];

export interface VerifyJwtOptions {
    algorithms?: jwt.Algorithm[];
    audience?: string | RegExp | Array<string | RegExp>;
    issuer?: string | string[];
    clockTolerance?: number;
}

export const verifyJwtUsingJwk = async (
    token: string,
    jwk: Jwk,
    options: VerifyJwtOptions = {}
): Promise<jwt.JwtPayload> => {
    // Casting to `any` because `jose` v5 has some incompatibilities with types.
    // v6 works as expected, but we can't have v6 because it's ESM-only.
    const key = (await importJWK(jwk)) as CryptoKey;
    const pemKey = await exportSPKI(key);

    const algorithms = options.algorithms ?? DEFAULT_ALLOWED_ALGORITHMS;

    try {
        const verified = jwt.verify(token, pemKey, {
            algorithms,
            audience: options.audience,
            issuer: options.issuer,
            clockTolerance: options.clockTolerance ?? 30
        });

        if (typeof verified === "string") {
            throw new JwtRejectedError("malformed", "payload is a string");
        }

        return verified;
    } catch (error) {
        if (error instanceof JwtRejectedError) {
            throw error;
        }
        if (error instanceof jwt.TokenExpiredError) {
            throw new JwtRejectedError("expired", error.message);
        }
        if (error instanceof jwt.NotBeforeError) {
            throw new JwtRejectedError("not_yet_valid", error.message);
        }
        if (error instanceof jwt.JsonWebTokenError) {
            const message = error.message || "";
            if (message.includes("audience")) {
                throw new JwtRejectedError("invalid_audience", message);
            }
            if (message.includes("issuer")) {
                throw new JwtRejectedError("invalid_issuer", message);
            }
            if (message.includes("algorithm")) {
                throw new JwtRejectedError("invalid_algorithm", message);
            }
            throw new JwtRejectedError("invalid_signature", message);
        }
        throw error;
    }
};
