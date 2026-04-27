import { describe, it, expect } from "vitest";
import { Container } from "@webiny/di";
import { InMemoryJtiReplayCache, JtiReplayCache } from "../JtiReplayCache.js";

const buildCache = (): JtiReplayCache.Interface => {
    const container = new Container();
    container.register(InMemoryJtiReplayCache);
    return container.resolve(JtiReplayCache);
};

describe("InMemoryJtiReplayCache", () => {
    it("accepts a fresh jti", async () => {
        const cache = buildCache();
        const fresh = await cache.checkAndStore("jti-1", Math.floor(Date.now() / 1000) + 3600);
        expect(fresh).toBe(true);
    });

    it("rejects a repeated jti while still valid", async () => {
        const cache = buildCache();
        const exp = Math.floor(Date.now() / 1000) + 3600;
        expect(await cache.checkAndStore("jti-1", exp)).toBe(true);
        expect(await cache.checkAndStore("jti-1", exp)).toBe(false);
    });

    it("accepts a jti whose previous record has expired", async () => {
        const cache = buildCache();
        const past = Math.floor(Date.now() / 1000) - 10;
        // First record an entry that is already in the past.
        expect(await cache.checkAndStore("jti-x", past)).toBe(true);
        // Now the same jti should be acceptable again because the prior one has expired.
        const future = Math.floor(Date.now() / 1000) + 3600;
        expect(await cache.checkAndStore("jti-x", future)).toBe(true);
    });

    it("treats different jtis independently", async () => {
        const cache = buildCache();
        const exp = Math.floor(Date.now() / 1000) + 3600;
        expect(await cache.checkAndStore("jti-A", exp)).toBe(true);
        expect(await cache.checkAndStore("jti-B", exp)).toBe(true);
        expect(await cache.checkAndStore("jti-A", exp)).toBe(false);
        expect(await cache.checkAndStore("jti-B", exp)).toBe(false);
    });
});
