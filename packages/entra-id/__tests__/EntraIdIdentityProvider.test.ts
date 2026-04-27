import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { Container } from "@webiny/di";
import { EntraIdIdentityProvider } from "~/api/features/EntraIdIdp/EntraIdIdentityProvider.js";
import {
    EntraIdIdpConfig,
    type EntraIdJwtPayload,
    type IEntraIdIdpConfig
} from "~/api/features/EntraIdIdp/abstractions.js";
import { OidcIdentityProvider } from "@webiny/api-core/idp";

const TENANT_A = "11111111-1111-1111-1111-111111111111";
const TENANT_B = "22222222-2222-2222-2222-222222222222";
const TENANT_FOREIGN = "99999999-9999-9999-9999-999999999999";

const buildProvider = (config: IEntraIdIdpConfig) => {
    const container = new Container();
    container.registerInstance(EntraIdIdpConfig, config);
    container.register(EntraIdIdentityProvider);
    return container.resolve(OidcIdentityProvider);
};

const baseDelegatedToken = (overrides: Partial<EntraIdJwtPayload> = {}): EntraIdJwtPayload => ({
    iss: `https://login.microsoftonline.com/${TENANT_A}/v2.0`,
    aud: "api://my-app",
    tid: TENANT_A,
    oid: "user-1-oid",
    preferred_username: "user1@example.com",
    scp: "user.read profile",
    ver: "2.0",
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600,
    ...overrides
});

const baseAppToken = (overrides: Partial<EntraIdJwtPayload> = {}): EntraIdJwtPayload => ({
    iss: `https://login.microsoftonline.com/${TENANT_A}/v2.0`,
    aud: "api://my-app",
    tid: TENANT_A,
    oid: "sp-1-oid",
    idtyp: "app",
    roles: ["Workflows.Execute"],
    ver: "2.0",
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600,
    ...overrides
});

let originalEnv: NodeJS.ProcessEnv;

beforeEach(() => {
    originalEnv = { ...process.env };
    delete process.env.ENTRA_ID_TENANT_ID;
    delete process.env.ENTRA_ID_CLIENT_ID;
    delete process.env.ENTRA_ID_AUDIENCE;
    delete process.env.ENTRA_ID_ALLOWED_TENANTS;
});

afterEach(() => {
    process.env = originalEnv;
});

describe("EntraIdIdentityProvider — applicability", () => {
    it("recognises tokens from login.microsoftonline.com", () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A]
        });

        expect(provider.isApplicable(baseDelegatedToken())).toBe(true);
    });

    it("recognises legacy v1 issuer (sts.windows.net)", () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A]
        });

        expect(
            provider.isApplicable(
                baseDelegatedToken({
                    iss: `https://sts.windows.net/${TENANT_A}/`
                })
            )
        ).toBe(true);
    });

    it("ignores tokens from other issuers", () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A]
        });

        expect(
            provider.isApplicable(baseDelegatedToken({ iss: "https://accounts.google.com" }))
        ).toBe(false);
    });

    it("ignores tokens with no issuer claim", () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A]
        });

        expect(provider.isApplicable({} as EntraIdJwtPayload)).toBe(false);
    });
});

describe("EntraIdIdentityProvider — multi-tenant tid validation", () => {
    it("accepts a token from an allow-listed tenant", async () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A, TENANT_B]
        });

        await expect(
            provider.verifyTokenClaims!(baseDelegatedToken({ tid: TENANT_B }))
        ).resolves.not.toThrow();
    });

    it("rejects a token from a tenant outside the allow-list", async () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A, TENANT_B]
        });

        await expect(
            provider.verifyTokenClaims!(baseDelegatedToken({ tid: TENANT_FOREIGN }))
        ).rejects.toThrow(/not in allow-list/);
    });

    it("rejects a token with no tid claim when allow-list configured", async () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A]
        });

        await expect(
            provider.verifyTokenClaims!(baseDelegatedToken({ tid: undefined }))
        ).rejects.toThrow(/missing tid/);
    });

    it("reads ENTRA_ID_ALLOWED_TENANTS from env when no config override given", async () => {
        process.env.ENTRA_ID_ALLOWED_TENANTS = `${TENANT_A},${TENANT_B}`;
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} })
        });

        await expect(
            provider.verifyTokenClaims!(baseDelegatedToken({ tid: TENANT_B }))
        ).resolves.not.toThrow();
        await expect(
            provider.verifyTokenClaims!(baseDelegatedToken({ tid: TENANT_FOREIGN }))
        ).rejects.toThrow();
    });

    it("does not enforce tenant pinning when no allow-list configured (common endpoint)", async () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} })
        });

        await expect(
            provider.verifyTokenClaims!(baseDelegatedToken({ tid: TENANT_FOREIGN }))
        ).resolves.not.toThrow();
    });
});

describe("EntraIdIdentityProvider — required scope/role enforcement", () => {
    it("rejects delegated tokens missing the required scope", async () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A],
            requiredScope: "Webiny.Admin"
        });

        await expect(
            provider.verifyTokenClaims!(baseDelegatedToken({ scp: "user.read" }))
        ).rejects.toThrow(/missing required scope/);
    });

    it("accepts delegated tokens with the required scope", async () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A],
            requiredScope: "Webiny.Admin"
        });

        await expect(
            provider.verifyTokenClaims!(
                baseDelegatedToken({ scp: "user.read Webiny.Admin profile" })
            )
        ).resolves.not.toThrow();
    });

    it("rejects application tokens missing the required role", async () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A],
            requiredRole: "Webiny.Service"
        });

        await expect(
            provider.verifyTokenClaims!(baseAppToken({ roles: ["Other.Role"] }))
        ).rejects.toThrow(/missing required role/);
    });

    it("accepts application tokens with the required role", async () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A],
            requiredRole: "Webiny.Service"
        });

        await expect(
            provider.verifyTokenClaims!(baseAppToken({ roles: ["Webiny.Service"] }))
        ).resolves.not.toThrow();
    });
});

describe("EntraIdIdentityProvider — identity mapping & token kind", () => {
    it("marks delegated tokens as external admin", async () => {
        const provider = buildProvider({
            getIdentity: (token, kind) => ({
                id: token.oid!,
                displayName: token.preferred_username ?? token.oid!,
                profile: { email: token.preferred_username, tokenKind: kind } as any
            }),
            allowedTenantIds: [TENANT_A]
        });

        const identity = await provider.getIdentity(baseDelegatedToken());

        expect(identity.type).toBe("admin");
        expect(identity.profile?.external).toBe(true);
        expect(identity.id).toBe("user-1-oid");
    });

    it("marks application/M2M tokens as service identity (non-external)", async () => {
        const provider = buildProvider({
            getIdentity: (token, kind) => ({
                id: token.oid!,
                displayName: `service:${token.oid}`,
                profile: { tokenKind: kind } as any
            }),
            allowedTenantIds: [TENANT_A]
        });

        const identity = await provider.getIdentity(baseAppToken());

        expect(identity.type).toBe("service");
        expect(identity.profile?.external).toBe(false);
        expect(identity.id).toBe("sp-1-oid");
    });

    it("treats a token with roles but no scp as application", async () => {
        const provider = buildProvider({
            getIdentity: (_token, kind) => ({
                id: "x",
                displayName: "x",
                profile: { tokenKind: kind } as any
            }),
            allowedTenantIds: [TENANT_A]
        });

        const identity = await provider.getIdentity(baseAppToken({ idtyp: undefined }));

        expect(identity.type).toBe("service");
    });
});

describe("EntraIdIdentityProvider — issuer and audience derivation", () => {
    it("uses the configured tenant id for the issuer URL", () => {
        process.env.ENTRA_ID_TENANT_ID = TENANT_A;
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} })
        });

        expect(provider.issuer).toBe(`https://login.microsoftonline.com/${TENANT_A}/v2.0`);
    });

    it("falls back to common endpoint when no tenant id configured", () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} })
        });

        expect(provider.issuer).toBe("https://login.microsoftonline.com/common/v2.0");
    });

    it("derives allowedIssuers from allowedTenantIds", () => {
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            allowedTenantIds: [TENANT_A, TENANT_B]
        });

        expect(provider.allowedIssuers).toEqual([
            `https://login.microsoftonline.com/${TENANT_A}/v2.0`,
            `https://sts.windows.net/${TENANT_A}/`,
            `https://login.microsoftonline.com/${TENANT_B}/v2.0`,
            `https://sts.windows.net/${TENANT_B}/`
        ]);
    });

    it("audience defaults to ENTRA_ID_AUDIENCE env var", () => {
        process.env.ENTRA_ID_AUDIENCE = "api://my-custom-app-uri";
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} })
        });

        expect(provider.audience).toBe("api://my-custom-app-uri");
    });

    it("audience config overrides env var", () => {
        process.env.ENTRA_ID_AUDIENCE = "should-be-ignored";
        const provider = buildProvider({
            getIdentity: () => ({ id: "x", displayName: "x", profile: {} }),
            audience: "api://config-wins"
        });

        expect(provider.audience).toBe("api://config-wins");
    });
});
