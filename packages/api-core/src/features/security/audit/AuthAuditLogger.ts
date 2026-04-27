import { createImplementation } from "@webiny/feature/api";
import { Logger } from "~/features/logger/abstractions.js";
import { AuthAuditLogger as AuthAuditLoggerAbstraction } from "./abstractions.js";
import type {
    AuthAuditEvent,
    AuthFailureEvent,
    AuthSuccessEvent,
    AuthorizationDenialEvent
} from "./abstractions.js";

const isFailureEvent = (event: AuthAuditEvent): event is AuthFailureEvent =>
    event.kind === "auth.failure";

const isSuccessEvent = (event: AuthAuditEvent): event is AuthSuccessEvent =>
    event.kind === "auth.success";

const isDenialEvent = (event: AuthAuditEvent): event is AuthorizationDenialEvent =>
    event.kind === "authz.denial";

/**
 * Default audit logger that writes structured events to the project's pino logger. Compliance
 * (SOC2, ISO 27001) requires a tamper-evident, query-able audit trail; routing through pino
 * means events flow into the same sink as other logs (CloudWatch, stdout, etc.).
 *
 * Projects can override this by registering their own `AuthAuditLogger` implementation in the
 * DI container — for example to forward events to Azure Monitor, Sentinel, or a SIEM.
 */
class AuthAuditLoggerImpl implements AuthAuditLoggerAbstraction.Interface {
    constructor(private logger: Logger.Interface) {}

    record(event: AuthAuditEvent): void {
        // Failures and denials are warnings (interesting events for an auditor); successes are info.
        if (isFailureEvent(event)) {
            this.logger.warn(
                {
                    audit: true,
                    ...event
                },
                `auth.failure: ${event.reason}`
            );
            return;
        }
        if (isDenialEvent(event)) {
            this.logger.warn(
                {
                    audit: true,
                    ...event
                },
                `authz.denial: ${event.permission}`
            );
            return;
        }
        if (isSuccessEvent(event)) {
            this.logger.info(
                {
                    audit: true,
                    ...event
                },
                `auth.success: ${event.identityId}`
            );
        }
    }
}

export const AuthAuditLogger = createImplementation({
    abstraction: AuthAuditLoggerAbstraction,
    implementation: AuthAuditLoggerImpl,
    dependencies: [Logger]
});
