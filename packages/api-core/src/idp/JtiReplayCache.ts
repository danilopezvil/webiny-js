import { createAbstraction, createImplementation } from "@webiny/feature/api";

/**
 * Detects re-use of JWT IDs (the `jti` claim) within their validity window. Storing the seen jti
 * for the duration of `exp - now` is enough: once a token expires it is rejected anyway by
 * `validateTimeClaims`, so replay is no longer possible.
 *
 * For multi-instance deployments this should be backed by a shared store (Redis, DynamoDB) —
 * the in-memory default below only protects within a single process.
 */
export interface IJtiReplayCache {
    /**
     * Mark a token's jti as seen until the given expiration timestamp (Unix seconds). Returns
     * true if the jti is fresh; false if it has already been seen and the token must be rejected.
     */
    checkAndStore(jti: string, expSeconds: number): Promise<boolean> | boolean;
}

export const JtiReplayCache = createAbstraction<IJtiReplayCache>("JtiReplayCache");

export namespace JtiReplayCache {
    export type Interface = IJtiReplayCache;
}

class InMemoryJtiReplayCacheImpl implements IJtiReplayCache {
    private seen = new Map<string, number>();
    private lastSweep = 0;

    checkAndStore(jti: string, expSeconds: number): boolean {
        this.maybeSweep();
        const now = Math.floor(Date.now() / 1000);
        const existing = this.seen.get(jti);
        if (existing && existing > now) {
            // Already seen within its validity window — replay attempt.
            return false;
        }
        this.seen.set(jti, expSeconds);
        return true;
    }

    private maybeSweep(): void {
        const now = Math.floor(Date.now() / 1000);
        // Sweep at most once a minute to keep the map from unbounded growth.
        if (now - this.lastSweep < 60) {
            return;
        }
        this.lastSweep = now;
        for (const [key, exp] of this.seen) {
            if (exp <= now) {
                this.seen.delete(key);
            }
        }
    }
}

/** Default in-memory implementation of `JtiReplayCache`. Override for multi-instance setups. */
export const InMemoryJtiReplayCache = createImplementation({
    abstraction: JtiReplayCache,
    implementation: InMemoryJtiReplayCacheImpl,
    dependencies: []
});
