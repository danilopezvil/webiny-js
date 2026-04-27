import { verifyJwtUsingJwk } from "~/features/security/utils/verifyJwtUsingJwk.js";
import type { IdentityData } from "~/features/security/IdentityContext/Identity.js";
import { JwkCache, JwtIdentityProvider, OidcIdentityProvider } from "./abstractions.js";
import { validateTimeClaims } from "./validateTimeClaims.js";
import { JwtRejectedError } from "./errors.js";
import { JtiReplayCache } from "./JtiReplayCache.js";
import { RevocationCheck } from "./RevocationCheck.js";

class OidcJwtIdentityProviderImpl implements JwtIdentityProvider.Interface {
    constructor(
        private oidcIdentityProviders: OidcIdentityProvider.Interface[],
        private jwksCache: JwkCache.Interface,
        private jtiCache?: JtiReplayCache.Interface,
        private revocationCheck?: RevocationCheck.Interface
    ) {}

    isApplicable(token: JwtIdentityProvider.JwtPayload): boolean {
        return this.oidcIdentityProviders.some(provider => provider.isApplicable(token));
    }

    async getIdentity(token: string, jwt: JwtIdentityProvider.Jwt): Promise<IdentityData | null> {
        const { header, payload } = jwt;

        const provider = this.getApplicableProvider(payload);

        if (!provider) {
            return null;
        }

        let verifiedPayload: JwtIdentityProvider.JwtPayload | undefined;
        try {
            verifiedPayload = await this.verifyToken(provider, token, header);
        } catch (error) {
            if (error instanceof JwtRejectedError) {
                // Verification failed for a known/expected reason (expired, bad signature, wrong
                // audience, etc.). Reject the token by returning null. Rejection reason will be
                // surfaced by the audit logger when it is wired in.
                return null;
            }
            throw error;
        }

        if (!verifiedPayload) {
            return null;
        }

        // Call config.getIdentity to get IdentityData
        const providerIdentity = await provider.getIdentity(verifiedPayload);

        const identity: IdentityData = {
            ...providerIdentity,
            type: providerIdentity.type ?? "admin"
        };

        // Handle default values
        const context = identity.context ?? { canAccessTenant: true, defaultTenantId: "root" };
        if (context.canAccessTenant === undefined) {
            context.canAccessTenant = true;
        }
        if (context.defaultTenantId === undefined) {
            context.defaultTenantId = "root";
        }

        identity.context = context;

        return identity;
    }

    private getApplicableProvider(
        payload: JwtIdentityProvider.JwtPayload
    ): OidcIdentityProvider.Interface | undefined {
        return this.oidcIdentityProviders.find(provider => provider.isApplicable(payload));
    }

    private async verifyToken(
        provider: OidcIdentityProvider.Interface,
        token: string,
        header: JwtIdentityProvider.JwtHeader
    ): Promise<JwtIdentityProvider.JwtPayload | undefined> {
        // If the implementation specifies a custom verification function, use it.
        if (typeof provider.verifyToken === "function") {
            const result = await provider.verifyToken(token);
            return result ?? undefined;
        }

        // Otherwise, continue with OIDC best practices, using JWKs.

        // Fetch JWKs from cache
        const jwks = await this.jwksCache.getKeys(provider.issuer);

        // Find matching JWK using header.kid
        const jwk = jwks.find(key => key.kid === header.kid);
        if (!jwk) {
            throw new JwtRejectedError("unknown_kid", `kid=${header.kid}`);
        }

        const audience = provider.audience ?? provider.clientId;
        const issuer = provider.allowedIssuers ?? provider.issuer;

        const verifiedPayload = await verifyJwtUsingJwk(token, jwk, {
            audience,
            issuer
        });

        // Enforce max-lifetime policy if configured.
        if (provider.maxLifetimeSeconds) {
            validateTimeClaims(verifiedPayload, {
                maxLifetimeSeconds: provider.maxLifetimeSeconds
            });
        }

        // Replay-detection (jti). We only run this if a JtiReplayCache is registered AND the
        // token actually carries a `jti` claim — providers that don't issue jti (some Entra ID
        // configurations) are effectively opted out, which matches Microsoft's guidance.
        if (this.jtiCache && typeof verifiedPayload.jti === "string" && verifiedPayload.exp) {
            const fresh = await this.jtiCache.checkAndStore(
                verifiedPayload.jti,
                verifiedPayload.exp
            );
            if (!fresh) {
                throw new JwtRejectedError("invalid_signature", "jti replay detected");
            }
        }

        // Call verifyTokenClaims if provided
        if (provider.verifyTokenClaims) {
            await provider.verifyTokenClaims(verifiedPayload);
        }

        // Continuous Access Evaluation / custom revocation check.
        if (this.revocationCheck) {
            const stillValid = await this.revocationCheck.isValid(verifiedPayload, token);
            if (!stillValid) {
                throw new JwtRejectedError("invalid_signature", "token revoked");
            }
        }

        return verifiedPayload;
    }
}

export const OidcJwtIdentityProvider = JwtIdentityProvider.createImplementation({
    implementation: OidcJwtIdentityProviderImpl,
    dependencies: [
        [OidcIdentityProvider, { multiple: true }],
        JwkCache,
        [JtiReplayCache, { optional: true }],
        [RevocationCheck, { optional: true }]
    ]
});
