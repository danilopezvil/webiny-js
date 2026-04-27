import type { JwtPayload } from "jsonwebtoken";

/**
 * Common values that appear in the `amr` (Authentication Methods References) claim. See RFC 8176.
 * Entra ID emits a subset of these depending on Conditional Access policies.
 *
 *   pwd  - password
 *   mfa  - multi-factor authentication was performed
 *   otp  - one-time password
 *   sms  - sent via SMS
 *   tel  - sent via telephone call
 *   geo  - based on location data
 *   user - user has been re-authenticated
 *   hwk  - hardware-based key (e.g. FIDO2 / WebAuthn)
 *   swk  - software-based key
 *   fpt  - fingerprint biometric
 *   face - facial recognition biometric
 */
export type AuthMethodReference =
    | "pwd"
    | "mfa"
    | "otp"
    | "sms"
    | "tel"
    | "geo"
    | "user"
    | "hwk"
    | "swk"
    | "fpt"
    | "face"
    | (string & {});

/**
 * Returns true if the token's `amr` claim contains any of the requested methods. Use to gate
 * sensitive operations (publishing, settings changes, etc.) behind step-up authentication.
 *
 * Example:
 *   if (!hasAuthMethod(token, "mfa")) {
 *     return Result.fail(new StepUpRequiredError());
 *   }
 */
export const hasAuthMethod = (
    token: JwtPayload & { amr?: string[] },
    method: AuthMethodReference | AuthMethodReference[]
): boolean => {
    const amr = token.amr;
    if (!Array.isArray(amr) || amr.length === 0) {
        return false;
    }

    const wanted = Array.isArray(method) ? method : [method];
    return wanted.some(m => amr.includes(m));
};

/**
 * Throws when none of the required methods are present in the token's `amr` claim. Designed
 * to be called from `verifyTokenClaims` callbacks.
 */
export const requireAuthMethods = (
    token: JwtPayload & { amr?: string[] },
    methods: AuthMethodReference | AuthMethodReference[]
): void => {
    if (!hasAuthMethod(token, methods)) {
        const list = Array.isArray(methods) ? methods.join(", ") : methods;
        throw new Error(
            `Token rejected: required authentication methods not satisfied (required one of: ${list})`
        );
    }
};
