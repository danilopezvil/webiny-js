import { describe, it, expect, beforeAll } from "vitest";
import { generateKeyPair, exportJWK, exportPKCS8, type JWK } from "jose";
import jwt from "jsonwebtoken";
import { verifyJwtUsingJwk } from "../verifyJwtUsingJwk.js";
import { JwtRejectedError } from "~/idp/errors.js";

let jwk: JWK;
let privatePem: string;
let hmacSecret: string;

beforeAll(async () => {
    const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
    jwk = { ...(await exportJWK(publicKey)), alg: "RS256", kid: "test-kid" };
    privatePem = await exportPKCS8(privateKey);

    // Used in the alg-confusion test below to attempt forging an HS256 token with the public key
    // material as a shared secret. Verification must reject regardless.
    hmacSecret = "shared-secret-not-allowed";
});

const sign = (
    payload: Record<string, unknown>,
    options: jwt.SignOptions & { algorithm: jwt.Algorithm } = { algorithm: "RS256" }
) => {
    return jwt.sign(payload, privatePem, { keyid: "test-kid", ...options });
};

describe("verifyJwtUsingJwk", () => {
    it("verifies a valid RS256 token signed with the matching private key", async () => {
        const token = sign({
            iss: "https://idp.example.com/",
            aud: "client-1",
            iat: Math.floor(Date.now() / 1000),
            exp: Math.floor(Date.now() / 1000) + 3600
        });

        const payload = await verifyJwtUsingJwk(token, jwk, {
            issuer: "https://idp.example.com/",
            audience: "client-1"
        });

        expect(payload.aud).toBe("client-1");
    });

    it("rejects a token whose audience does not match", async () => {
        const token = sign({
            iss: "https://idp.example.com/",
            aud: "wrong-audience",
            exp: Math.floor(Date.now() / 1000) + 3600
        });

        try {
            await verifyJwtUsingJwk(token, jwk, {
                issuer: "https://idp.example.com/",
                audience: "client-1"
            });
            expect.fail("expected to throw");
        } catch (err) {
            expect(err).toBeInstanceOf(JwtRejectedError);
            expect((err as JwtRejectedError).reason).toBe("invalid_audience");
        }
    });

    it("rejects a token whose issuer does not match", async () => {
        const token = sign({
            iss: "https://attacker.example.com/",
            aud: "client-1",
            exp: Math.floor(Date.now() / 1000) + 3600
        });

        try {
            await verifyJwtUsingJwk(token, jwk, {
                issuer: "https://idp.example.com/",
                audience: "client-1"
            });
            expect.fail("expected to throw");
        } catch (err) {
            expect((err as JwtRejectedError).reason).toBe("invalid_issuer");
        }
    });

    it("rejects an expired token", async () => {
        const token = sign({
            iss: "https://idp.example.com/",
            aud: "client-1",
            iat: Math.floor(Date.now() / 1000) - 7200,
            exp: Math.floor(Date.now() / 1000) - 3600
        });

        try {
            await verifyJwtUsingJwk(token, jwk, {
                issuer: "https://idp.example.com/",
                audience: "client-1"
            });
            expect.fail("expected to throw");
        } catch (err) {
            expect((err as JwtRejectedError).reason).toBe("expired");
        }
    });

    it("rejects HS256-signed tokens (alg-confusion defence)", async () => {
        const token = jwt.sign(
            {
                iss: "https://idp.example.com/",
                aud: "client-1",
                exp: Math.floor(Date.now() / 1000) + 3600
            },
            hmacSecret,
            { algorithm: "HS256", keyid: "test-kid" }
        );

        try {
            await verifyJwtUsingJwk(token, jwk, {
                issuer: "https://idp.example.com/",
                audience: "client-1"
            });
            expect.fail("expected to throw");
        } catch (err) {
            expect(err).toBeInstanceOf(JwtRejectedError);
            // Either invalid_algorithm or invalid_signature depending on jsonwebtoken's path.
            const reason = (err as JwtRejectedError).reason;
            expect(["invalid_algorithm", "invalid_signature"]).toContain(reason);
        }
    });

    it("rejects an unsigned (alg=none) token", async () => {
        const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString(
            "base64url"
        );
        const payload = Buffer.from(
            JSON.stringify({
                iss: "https://idp.example.com/",
                aud: "client-1",
                exp: Math.floor(Date.now() / 1000) + 3600
            })
        ).toString("base64url");
        const token = `${header}.${payload}.`;

        try {
            await verifyJwtUsingJwk(token, jwk, {
                issuer: "https://idp.example.com/",
                audience: "client-1"
            });
            expect.fail("expected to throw");
        } catch (err) {
            expect(err).toBeInstanceOf(JwtRejectedError);
        }
    });
});
