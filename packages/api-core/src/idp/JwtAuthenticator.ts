import jwt from "jsonwebtoken";
import { Authenticator } from "~/features/security/authentication/Authenticator/abstractions.js";
import { IdentityProvider, JwtIdentityProvider } from "./abstractions.js";
import { isJwt } from "~/features/security/utils/isJwt.js";
import { validateTimeClaims } from "./validateTimeClaims.js";
import { JwtRejectedError } from "./errors.js";
import type { IdentityData } from "~/features/security/IdentityContext/Identity.js";

class JwtAuthenticatorImpl implements Authenticator.Interface {
    constructor(private providers: JwtIdentityProvider.Interface[]) {}

    async authenticate(token: string): Promise<IdentityData | null> {
        if (!isJwt(token)) {
            return null;
        }

        // Decode JWT to get payload
        const decoded = jwt.decode(token, { complete: true });
        if (!decoded || typeof decoded === "string") {
            return null;
        }

        if (typeof decoded.payload === "string") {
            return null;
        }

        // Pre-flight time-claims validation. We reject expired/not-yet-valid tokens before
        // running any provider-specific verification — this prevents the system from accepting
        // a token whose signature happens to be valid but whose lifetime has passed.
        // The provider will re-validate `exp`/`nbf` during signature verification with a
        // matching clock tolerance, so this acts as defence-in-depth.
        try {
            validateTimeClaims(decoded.payload);
        } catch (error) {
            if (error instanceof JwtRejectedError) {
                return null;
            }
            throw error;
        }

        for (const provider of this.providers) {
            // Check if provider is applicable
            if (provider.isApplicable(decoded.payload as IdentityProvider.JwtPayload)) {
                // Use provider to get identity
                const identity = await provider.getIdentity(
                    token,
                    decoded as JwtIdentityProvider.Jwt
                );

                if (identity) {
                    // We treat all IDP identities as external by default.
                    const isExternal = identity.profile?.external ?? true;
                    return {
                        ...identity,
                        type: identity.type ?? "admin",
                        profile: {
                            ...(identity.profile ?? {}),
                            external: isExternal
                        }
                    };
                }
            }
        }

        // No applicable provider found
        return null;
    }
}

export const JwtAuthenticator = Authenticator.createImplementation({
    implementation: JwtAuthenticatorImpl,
    dependencies: [[JwtIdentityProvider, { multiple: true }]]
});
