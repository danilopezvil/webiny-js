import { describe, it, expect, vi } from "vitest";
import { Container } from "@webiny/di";
import jwt from "jsonwebtoken";
import { JwtAuthenticator } from "../JwtAuthenticator.js";
import { JwtIdentityProvider } from "../abstractions.js";
import { Authenticator } from "~/features/security/authentication/Authenticator/abstractions.js";

const buildAuthenticator = (provider: JwtIdentityProvider.Interface) => {
    const container = new Container();
    container.registerInstance(JwtIdentityProvider, provider);
    container.register(JwtAuthenticator);
    return container.resolve(Authenticator);
};

const signUnsigned = (payload: Record<string, unknown>) => {
    return jwt.sign(payload, "test-secret", { algorithm: "HS256" });
};

describe("JwtAuthenticator", () => {
    it("returns null for non-JWT tokens", async () => {
        const provider: JwtIdentityProvider.Interface = {
            isApplicable: vi.fn(() => true),
            getIdentity: vi.fn()
        };
        const authenticator = buildAuthenticator(provider);

        const result = await authenticator.authenticate("not-a-jwt");

        expect(result).toBeNull();
        expect(provider.isApplicable).not.toHaveBeenCalled();
    });

    it("rejects expired tokens before invoking any provider", async () => {
        const provider: JwtIdentityProvider.Interface = {
            isApplicable: vi.fn(() => true),
            getIdentity: vi.fn()
        };
        const authenticator = buildAuthenticator(provider);

        const expiredToken = signUnsigned({
            exp: Math.floor(Date.now() / 1000) - 3600,
            iat: Math.floor(Date.now() / 1000) - 7200
        });

        const result = await authenticator.authenticate(expiredToken);

        expect(result).toBeNull();
        expect(provider.isApplicable).not.toHaveBeenCalled();
        expect(provider.getIdentity).not.toHaveBeenCalled();
    });

    it("rejects tokens without an exp claim", async () => {
        const provider: JwtIdentityProvider.Interface = {
            isApplicable: vi.fn(() => true),
            getIdentity: vi.fn()
        };
        const authenticator = buildAuthenticator(provider);

        const noExpToken = signUnsigned({ sub: "user-1" });

        const result = await authenticator.authenticate(noExpToken);

        expect(result).toBeNull();
        expect(provider.isApplicable).not.toHaveBeenCalled();
    });

    it("delegates to a matching provider for valid tokens", async () => {
        const provider: JwtIdentityProvider.Interface = {
            isApplicable: vi.fn(() => true),
            getIdentity: vi.fn(async () => ({
                id: "user-1",
                displayName: "User One",
                profile: { email: "u1@example.com" }
            }))
        };
        const authenticator = buildAuthenticator(provider);

        const validToken = signUnsigned({
            sub: "user-1",
            iat: Math.floor(Date.now() / 1000),
            exp: Math.floor(Date.now() / 1000) + 3600
        });

        const result = await authenticator.authenticate(validToken);

        expect(result).not.toBeNull();
        expect(result?.id).toBe("user-1");
        expect(result?.type).toBe("admin");
        expect(result?.profile?.external).toBe(true);
        expect(provider.getIdentity).toHaveBeenCalledTimes(1);
    });

    it("returns null when no provider claims the token", async () => {
        const provider: JwtIdentityProvider.Interface = {
            isApplicable: vi.fn(() => false),
            getIdentity: vi.fn()
        };
        const authenticator = buildAuthenticator(provider);

        const validToken = signUnsigned({
            sub: "user-1",
            iat: Math.floor(Date.now() / 1000),
            exp: Math.floor(Date.now() / 1000) + 3600
        });

        const result = await authenticator.authenticate(validToken);

        expect(result).toBeNull();
        expect(provider.getIdentity).not.toHaveBeenCalled();
    });
});
