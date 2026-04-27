import type { JwtPayload as IJwtPayload, JwtHeader as IJwtHeader } from "jsonwebtoken";
import { createAbstraction } from "@webiny/feature/api";
import type { IdentityData as IIdentityData } from "~/features/security/IdentityContext/Identity.js";
import type { Jwk as IJwk } from "~/features/security/utils/verifyJwtUsingJwk.js";

export type IJwt = {
    header: IJwtHeader;
    payload: IJwtPayload;
};

export type OptionalExternal<T> = Omit<T, "external"> & { external?: boolean };

export type IProviderIdentityData = Omit<IIdentityData, "type" | "profile"> & {
    /**
     * Defaults to `admin` it omitted.
     */
    type?: string;
    profile?: OptionalExternal<NonNullable<IIdentityData["profile"]>>;
};

// Generic Idp Provider
export interface IIdentityProvider {
    isApplicable(token: string): boolean;
    getIdentity(token: string): Promise<IProviderIdentityData | null>;
}

/** Generic identity provider for token-based authentication. */
export const IdentityProvider = createAbstraction<IIdentityProvider>("IdentityProvider");

export namespace IdentityProvider {
    export type Interface = IIdentityProvider;
    export type IdentityData = IProviderIdentityData;
    export type JwtPayload = IJwtPayload;
}

export interface IJwtIdentityProvider {
    isApplicable(token: IJwtPayload): boolean;
    getIdentity(token: string, jwt: IJwt): Promise<IProviderIdentityData | null>;
}

/** JWT-specific identity provider for token validation. */
export const JwtIdentityProvider = createAbstraction<IJwtIdentityProvider>("JwtIdentityProvider");

export namespace JwtIdentityProvider {
    export type Interface = IJwtIdentityProvider;
    export type Jwt = IJwt;
    export type JwtPayload = IJwtPayload;
    export type JwtHeader = IJwtHeader;
    export type IdentityData = IProviderIdentityData;
}

// OIDC Provider
export interface IOidcIdentityProvider {
    issuer: string;
    clientId: string;
    /**
     * Optional explicit audience(s) to validate against the token's `aud` claim. When omitted,
     * `clientId` is used as the audience. Some providers (e.g. Entra ID) issue tokens whose
     * audience is an App ID URI distinct from the client ID, so this can be set explicitly.
     */
    audience?: string | string[];
    /**
     * Optional list of accepted issuers. When set, takes precedence over `issuer` for validation.
     * Useful for multi-tenant scenarios where several issuer URLs are valid (e.g. one per tenant).
     */
    allowedIssuers?: string[];
    /**
     * Optional max accepted token lifetime in seconds. Tokens whose `exp - iat` exceeds this are
     * rejected, regardless of what the IdP issued. Used to enforce compliance policies.
     */
    maxLifetimeSeconds?: number;
    isApplicable(token: IJwtPayload): boolean;
    getIdentity(jwt: IJwtPayload): Promise<IProviderIdentityData>;
    verifyToken?(token: string): Promise<IJwtPayload | undefined>;
    verifyTokenClaims?(token: IJwtPayload): Promise<void>;
}

/** OIDC-compliant identity provider with issuer validation. */
export const OidcIdentityProvider =
    createAbstraction<IOidcIdentityProvider>("OidcIdentityProvider");

export namespace OidcIdentityProvider {
    export type Interface = IOidcIdentityProvider;
    export type JwtPayload = IJwtPayload;
    export type IdentityData = IProviderIdentityData;
}

interface IJwkCache {
    getKeys(issuer: string): Promise<IJwk[]>;
}

/** Cache for JSON Web Keys used in JWT verification. */
export const JwkCache = createAbstraction<IJwkCache>("JwkCache");
export namespace JwkCache {
    export type Interface = IJwkCache;
    export type Jwk = IJwk;
}
