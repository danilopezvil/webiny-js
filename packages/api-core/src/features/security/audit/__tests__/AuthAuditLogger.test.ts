import { describe, it, expect, beforeEach } from "vitest";
import { Container } from "@webiny/di";
import { AuthAuditLogger as AuthAuditLoggerAbstraction } from "../abstractions.js";
import { AuthAuditLogger } from "../AuthAuditLogger.js";
import { Logger } from "~/features/logger/abstractions.js";

class CapturingLogger implements Logger.Interface {
    public infos: Array<{ obj: any; msg?: string }> = [];
    public warns: Array<{ obj: any; msg?: string }> = [];

    trace(): void {}
    debug(): void {}
    info(obj: any, msg?: string) {
        this.infos.push({ obj, msg });
    }
    warn(obj: any, msg?: string) {
        this.warns.push({ obj, msg });
    }
    error(): void {}
    fatal(): void {}
    log(): void {}
}

let capturing: CapturingLogger;
let auditLogger: AuthAuditLoggerAbstraction.Interface;

beforeEach(() => {
    const container = new Container();
    capturing = new CapturingLogger();
    container.registerInstance(Logger, capturing);
    container.register(AuthAuditLogger);
    auditLogger = container.resolve(AuthAuditLoggerAbstraction);
});

describe("AuthAuditLogger", () => {
    it("logs auth.success events at info level with audit=true", () => {
        auditLogger.record({
            kind: "auth.success",
            timestamp: "2026-04-27T12:00:00Z",
            mechanism: "jwt",
            identityId: "user-1-oid",
            displayName: "user@example.com",
            issuer: "https://login.microsoftonline.com/tenant-a/v2.0",
            idpTenantId: "tenant-a",
            external: true
        });

        expect(capturing.infos).toHaveLength(1);
        expect(capturing.warns).toHaveLength(0);
        expect(capturing.infos[0].obj.audit).toBe(true);
        expect(capturing.infos[0].obj.kind).toBe("auth.success");
        expect(capturing.infos[0].obj.identityId).toBe("user-1-oid");
        expect(capturing.infos[0].msg).toContain("user-1-oid");
    });

    it("logs auth.failure events at warn level with the reason", () => {
        auditLogger.record({
            kind: "auth.failure",
            timestamp: "2026-04-27T12:00:00Z",
            mechanism: "jwt",
            reason: "expired",
            detail: "exp=123 now=456"
        });

        expect(capturing.warns).toHaveLength(1);
        expect(capturing.infos).toHaveLength(0);
        expect(capturing.warns[0].obj.reason).toBe("expired");
        expect(capturing.warns[0].msg).toContain("expired");
    });

    it("logs authz.denial events at warn level", () => {
        auditLogger.record({
            kind: "authz.denial",
            timestamp: "2026-04-27T12:00:00Z",
            identityId: "user-1",
            permission: "cms.contentEntry.publish"
        });

        expect(capturing.warns).toHaveLength(1);
        expect(capturing.warns[0].obj.permission).toBe("cms.contentEntry.publish");
        expect(capturing.warns[0].msg).toContain("cms.contentEntry.publish");
    });
});
