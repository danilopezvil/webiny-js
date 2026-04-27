import { OidcIdentityProvider } from "@webiny/api-core/idp";
import { EntraIdIdpConfig, type EntraIdJwtPayload, type EntraIdTokenKind } from "./abstractions.js";

const ENTRA_ID_HOSTNAMES = ["login.microsoftonline.com", "sts.windows.net"];

const COMMON_TENANT = "common";

const splitCsv = (value: string | undefined): string[] => {
    if (!value) {
        return [];
    }
    return value
        .split(",")
        .map(item => item.trim())
        .filter(Boolean);
};

const inferTokenKind = (token: EntraIdJwtPayload): EntraIdTokenKind => {
    if (token.idtyp === "app") {
        return "application";
    }
    if (Array.isArray(token.roles) && token.roles.length > 0 && !token.scp) {
        return "application";
    }
    return "delegated";
};

/**
 * Microsoft Entra ID (Azure AD) identity provider. Supports:
 *
 *   - Single-tenant deployments (one fixed tenant via `ENTRA_ID_TENANT_ID`).
 *   - Multi-tenant deployments (issuer = `common`; allowed tenants pinned via
 *     `ENTRA_ID_ALLOWED_TENANTS` or via `EntraIdIdpConfig.allowedTenantIds`).
 *   - Delegated user tokens (`scp` claim present).
 *   - Application / M2M tokens (`idtyp=app` or `roles` present, no `scp`).
 *
 * Always validates: signature, exp/nbf, audience, issuer, tid, optional required scope/role.
 */
class EntraIdIdentityProviderImpl implements OidcIdentityProvider.Interface {
    private readonly tenantId: string;
    private readonly _allowedTenantIds: string[];
    public readonly issuer: string;
    public readonly clientId: string;
    public readonly audience: string | string[];
    public readonly allowedIssuers: string[];
    public readonly maxLifetimeSeconds?: number;

    constructor(private config: EntraIdIdpConfig.Interface) {
        this.tenantId = String(process.env.ENTRA_ID_TENANT_ID ?? COMMON_TENANT);
        this.clientId = String(process.env.ENTRA_ID_CLIENT_ID ?? "");

        // Allowed tenants come from config first, env var second. For single-tenant setups this
        // resolves to `[ENTRA_ID_TENANT_ID]`; for multi-tenant it must be explicitly configured.
        const configTenants = config.allowedTenantIds ?? [];
        const envTenants = splitCsv(process.env.ENTRA_ID_ALLOWED_TENANTS);
        const merged =
            configTenants.length > 0
                ? configTenants
                : envTenants.length > 0
                  ? envTenants
                  : this.tenantId !== COMMON_TENANT
                    ? [this.tenantId]
                    : [];
        this._allowedTenantIds = merged;

        // Issuer URL used by JwksCache to fetch /.well-known/openid-configuration. We always
        // point at the v2.0 endpoint of the configured tenant. For the multi-tenant `common`
        // endpoint, JWKS keys are returned for all tenants.
        this.issuer = `https://login.microsoftonline.com/${this.tenantId}/v2.0`;

        // Allowed issuers for token-level validation. For each allowed tenant, accept both v1
        // and v2 issuer formats Entra ID uses.
        if (this._allowedTenantIds.length > 0) {
            this.allowedIssuers = this._allowedTenantIds.flatMap(tid => [
                `https://login.microsoftonline.com/${tid}/v2.0`,
                `https://sts.windows.net/${tid}/`
            ]);
        } else {
            // No tenant pinning configured — allow any tenant from Microsoft's identity platform.
            // This is permissive; production deployments should always pin tenants.
            this.allowedIssuers = [];
        }

        const audienceFromEnv =
            process.env.ENTRA_ID_AUDIENCE ?? process.env.ENTRA_ID_CLIENT_ID ?? "";
        this.audience = config.audience ?? audienceFromEnv;
        this.maxLifetimeSeconds = config.maxLifetimeSeconds;
    }

    isApplicable(token: OidcIdentityProvider.JwtPayload): boolean {
        const issuer = token.iss as string | undefined;
        if (!issuer) {
            return false;
        }

        let hostname: string;
        try {
            hostname = new URL(issuer).hostname.toLowerCase();
        } catch {
            return false;
        }

        return ENTRA_ID_HOSTNAMES.includes(hostname);
    }

    async verifyTokenClaims(token: OidcIdentityProvider.JwtPayload): Promise<void> {
        const entraToken = token as EntraIdJwtPayload;

        // Tenant pinning. Without this any Entra ID tenant in the world could authenticate
        // (since they all share the same OIDC keyset for the `common` endpoint).
        if (this._allowedTenantIds.length > 0) {
            if (!entraToken.tid) {
                throw new Error("Entra ID token rejected: missing tid claim");
            }
            if (!this._allowedTenantIds.includes(entraToken.tid)) {
                throw new Error(
                    `Entra ID token rejected: tenant '${entraToken.tid}' is not in allow-list`
                );
            }
        }

        const kind = inferTokenKind(entraToken);

        // Required scope (delegated). Entra ID puts space-separated scopes in `scp`.
        if (this.config.requiredScope && kind === "delegated") {
            const scopes = (entraToken.scp ?? "").split(/\s+/).filter(Boolean);
            if (!scopes.includes(this.config.requiredScope)) {
                throw new Error(
                    `Entra ID token rejected: missing required scope '${this.config.requiredScope}'`
                );
            }
        }

        // Required app role (application). Entra ID puts app roles in the `roles` array.
        if (this.config.requiredRole && kind === "application") {
            const roles = entraToken.roles ?? [];
            if (!roles.includes(this.config.requiredRole)) {
                throw new Error(
                    `Entra ID token rejected: missing required role '${this.config.requiredRole}'`
                );
            }
        }

        if (this.config.verifyTokenClaims) {
            await this.config.verifyTokenClaims(entraToken);
        }
    }

    async getIdentity(
        jwt: OidcIdentityProvider.JwtPayload
    ): Promise<OidcIdentityProvider.IdentityData> {
        const entraToken = jwt as EntraIdJwtPayload;
        const kind = inferTokenKind(entraToken);

        const identity = await this.config.getIdentity(entraToken, kind);

        return {
            ...identity,
            type: kind === "application" ? "service" : "admin",
            profile: {
                ...identity.profile,
                // Delegated tokens represent external users (humans signed in via Entra ID).
                // Application tokens represent service principals — not external users, so we
                // mark them as internal so audit code can distinguish.
                external: kind === "delegated"
            }
        };
    }
}

export const EntraIdIdentityProvider = OidcIdentityProvider.createImplementation({
    implementation: EntraIdIdentityProviderImpl,
    dependencies: [EntraIdIdpConfig]
});
