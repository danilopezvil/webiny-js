import { createAbstraction } from "@webiny/feature/api";
import type { JwtPayload } from "jsonwebtoken";

/**
 * Hook for token revocation checks (Continuous Access Evaluation, custom revocation lists, etc).
 * Webiny calls this after signature/claims validation; if it returns false, the token is rejected.
 *
 * Default implementation: not registered (all tokens accepted that pass standard validation).
 * To enable CAE: register an implementation that consults Microsoft Graph's continuousAccessEvaluation
 * endpoint, or a local revocation list maintained from CAE webhooks. See:
 *   https://learn.microsoft.com/en-us/entra/identity-platform/app-resilience-continuous-access-evaluation
 */
export interface IRevocationCheck {
    /**
     * Return true if the token is still valid (not revoked); false to reject.
     * May also throw an error to surface a specific reason via the audit log.
     */
    isValid(token: JwtPayload, rawToken: string): Promise<boolean> | boolean;
}

export const RevocationCheck = createAbstraction<IRevocationCheck>("RevocationCheck");

export namespace RevocationCheck {
    export type Interface = IRevocationCheck;
}
