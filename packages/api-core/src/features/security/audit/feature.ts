import { createFeature } from "@webiny/feature/api";
import { AuthAuditLogger } from "./AuthAuditLogger.js";

export const AuthAuditFeature = createFeature({
    name: "AuthAudit",
    register(container) {
        container.register(AuthAuditLogger).inSingletonScope();
    }
});
