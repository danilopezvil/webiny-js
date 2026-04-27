import type jwt from "jsonwebtoken";
import type { IdentityData } from "@webiny/api-core/idp";
import { createAbstraction } from "@webiny/feature/api";

/**
 * Identity returned by Entra ID identity mapping. The provider sets `external: true` for
 * delegated users (real humans signed in) and `external: false` for application identities
 * (M2M / service principals authenticated via client_credentials).
 */
export type EntraIdIdentity = Omit<IdentityData, "type"> & {
    profile: Omit<NonNullable<IdentityData["profile"]>, "external">;
};

/**
 * Distinguishes which Entra ID flow a token came from. Determined by the `idtyp` claim
 * and the presence of `scp` (delegated) vs `roles` (application).
 */
export type EntraIdTokenKind = "delegated" | "application";

export interface EntraIdJwtPayload extends jwt.JwtPayload {
    /** Entra ID tenant ID (GUID). Always present in valid Entra ID tokens. */
    tid?: string;
    /** Stable object identifier for the user or service principal. */
    oid?: string;
    /** Scopes granted to the calling user/app (delegated flows). */
    scp?: string;
    /** App roles granted to the calling app (application flows). */
    roles?: string[];
    /** "app" for application-only (M2M) tokens; absent for delegated tokens. */
    idtyp?: string;
    /** Token version: "1.0" or "2.0". */
    ver?: string;
    /** Username claim in v2.0 tokens. */
    preferred_username?: string;
    /** Authentication Methods References (claims about how the user authenticated). */
    amr?: string[];
}

export interface IEntraIdIdpConfig {
    /**
     * Map an Entra ID JWT payload into a Webiny identity. Receives the verified payload along
     * with the kind of token (delegated vs application) so the caller can branch its mapping.
     */
    getIdentity(
        token: EntraIdJwtPayload,
        kind: EntraIdTokenKind
    ): Promise<EntraIdIdentity> | EntraIdIdentity;

    /**
     * Optional extra validation. Throw to reject the token. Receives the verified payload
     * (signature, exp, aud, iss, tid all already validated by Webiny).
     */
    verifyTokenClaims?(token: EntraIdJwtPayload): Promise<void> | void;

    /**
     * Optional override for the list of allowed tenants. When set, replaces the value derived
     * from `ENTRA_ID_ALLOWED_TENANTS` env var.
     */
    allowedTenantIds?: string[];

    /**
     * Optional override for the audience (App ID URI or client ID) used to validate `aud`.
     * Defaults to `ENTRA_ID_AUDIENCE` or `ENTRA_ID_CLIENT_ID` env var.
     */
    audience?: string | string[];

    /**
     * Optional max accepted token lifetime in seconds. Tokens with exp - iat exceeding this
     * are rejected, regardless of what Entra ID issued. Defaults to no enforcement.
     */
    maxLifetimeSeconds?: number;

    /**
     * Required scope (delegated tokens) — token's `scp` must include this value. Optional.
     */
    requiredScope?: string;

    /**
     * Required app role (application tokens) — token's `roles` must include this value. Optional.
     */
    requiredRole?: string;
}

export const EntraIdIdpConfig = createAbstraction<IEntraIdIdpConfig>("EntraIdIdpConfig");

export namespace EntraIdIdpConfig {
    export type Interface = IEntraIdIdpConfig;
    export type IdentityData = EntraIdIdentity;
    export type JwtPayload = EntraIdJwtPayload;
    export type TokenKind = EntraIdTokenKind;
}
