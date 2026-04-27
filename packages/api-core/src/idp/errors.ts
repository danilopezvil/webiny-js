export type JwtRejectionReason =
    | "malformed"
    | "expired"
    | "not_yet_valid"
    | "issued_in_future"
    | "invalid_signature"
    | "unknown_kid"
    | "invalid_audience"
    | "invalid_issuer"
    | "invalid_algorithm"
    | "missing_required_claim"
    | "lifetime_exceeded";

export class JwtRejectedError extends Error {
    public readonly reason: JwtRejectionReason;
    public readonly detail?: string;

    constructor(reason: JwtRejectionReason, detail?: string) {
        super(detail ? `JWT rejected: ${reason} (${detail})` : `JWT rejected: ${reason}`);
        this.name = "JwtRejectedError";
        this.reason = reason;
        this.detail = detail;
    }
}
