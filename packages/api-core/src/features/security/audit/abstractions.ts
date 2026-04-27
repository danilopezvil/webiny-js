import { createAbstraction } from "@webiny/feature/api";
import type { JwtRejectionReason } from "~/idp/errors.js";

/**
 * Base shape of an authentication audit event. Implementations receive these structures and may
 * route them to any sink (console, Azure Monitor, SIEM, file, etc).
 */
export interface AuthEventBase {
    /** ISO-8601 timestamp when the event occurred. */
    timestamp: string;
    /** Tenant the request was scoped to (defaults to "root"). */
    tenant?: string;
    /** Source IP, if known. */
    ip?: string;
    /** Optional request id for tracing. */
    requestId?: string;
}

export interface AuthSuccessEvent extends AuthEventBase {
    kind: "auth.success";
    /** Mechanism that produced the identity. */
    mechanism: "jwt" | "api-key" | "cookie" | "custom";
    /** Stable identity id (oid for Entra, user id for Webiny, key id for api-keys). */
    identityId: string;
    /** Display name or username. */
    displayName?: string;
    /** Identity type ("admin", "service", "api-key", etc.). */
    identityType?: string;
    /** OIDC issuer URL when mechanism is "jwt". */
    issuer?: string;
    /** Tenant id from the JWT (`tid` for Entra ID). */
    idpTenantId?: string;
    /** True for tokens representing humans, false for service principals / api keys. */
    external?: boolean;
}

export interface AuthFailureEvent extends AuthEventBase {
    kind: "auth.failure";
    mechanism: "jwt" | "api-key" | "cookie" | "custom";
    /** Why the token was rejected. */
    reason: JwtRejectionReason | "expired_api_key" | "unknown_token" | "missing_token";
    /** Optional structured detail about the rejection. */
    detail?: string;
    /** Issuer claimed by the rejected token, if extractable. */
    issuer?: string;
    /** Tenant id claimed by the rejected token, if extractable. */
    idpTenantId?: string;
}

export interface AuthorizationDenialEvent extends AuthEventBase {
    kind: "authz.denial";
    identityId: string;
    permission: string;
    resource?: string;
}

export type AuthAuditEvent = AuthSuccessEvent | AuthFailureEvent | AuthorizationDenialEvent;

export interface IAuthAuditLogger {
    record(event: AuthAuditEvent): void | Promise<void>;
}

/** Records authentication & authorization events for compliance audit trails. */
export const AuthAuditLogger = createAbstraction<IAuthAuditLogger>("AuthAuditLogger");

export namespace AuthAuditLogger {
    export type Interface = IAuthAuditLogger;
    export type Event = AuthAuditEvent;
    export type SuccessEvent = AuthSuccessEvent;
    export type FailureEvent = AuthFailureEvent;
    export type DenialEvent = AuthorizationDenialEvent;
}
