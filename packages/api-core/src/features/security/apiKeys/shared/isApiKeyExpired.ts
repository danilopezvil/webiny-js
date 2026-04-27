import type { ApiKey } from "./types.js";

/**
 * Returns true if the given API key has an `expiresAt` timestamp in the past. API keys with no
 * `expiresAt` (or `null`) never expire.
 */
export const isApiKeyExpired = (
    apiKey: Pick<ApiKey, "expiresAt">,
    now: Date = new Date()
): boolean => {
    if (!apiKey.expiresAt) {
        return false;
    }
    const expires = new Date(apiKey.expiresAt);
    if (Number.isNaN(expires.getTime())) {
        return false;
    }
    return expires.getTime() <= now.getTime();
};
