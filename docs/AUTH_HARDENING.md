# Authentication & Authorization Hardening — Entra ID + Compliance

Branch: `claude/entra-id-token-security-1s0nc`
Commit: `76cb26e9`
Date: 2026-04-27

---

## 1. Resumen del cambio

Este commit endurece la autenticación y autorización de Webiny para cumplir requisitos de SOC 2 / ISO 27001 / ENS, y añade soporte nativo para **Microsoft Entra ID (Azure AD)** como identity provider OIDC.

### Cambio crítico: validación de expiración JWT

Antes de este commit, `JwtAuthenticator.ts` contenía un `TODO: validate expiration claim and exit early if expired`. **Cualquier JWT con firma válida pero `exp` en el pasado seguía autenticando.** Esta vulnerabilidad queda corregida.

### Paquete nuevo

- `@webiny/entra-id` — Identity provider para Microsoft Entra ID (multi-tenant, delegated + M2M).

### Paquetes modificados

- `@webiny/api-core` — Núcleo de auth/audit.

---

## 2. Registro de cambios por fase

### Phase 1 — Token validation hardening

| Archivo | Cambio |
|---|---|
| `packages/api-core/src/idp/JwtAuthenticator.ts` | Pre-flight de `exp`/`nbf` antes de invocar providers. Tokens expirados rechazados sin alcanzar lógica de provider. |
| `packages/api-core/src/idp/validateTimeClaims.ts` *(nuevo)* | Validador puro de claims temporales: `exp`, `nbf`, `iat`, max-lifetime. Tolerancia de clock skew configurable (default 30s). |
| `packages/api-core/src/idp/errors.ts` *(nuevo)* | `JwtRejectedError` tipado con `JwtRejectionReason`: `expired`, `not_yet_valid`, `invalid_signature`, `unknown_kid`, `invalid_audience`, `invalid_issuer`, `invalid_algorithm`, `missing_required_claim`, `lifetime_exceeded`. |
| `packages/api-core/src/features/security/utils/verifyJwtUsingJwk.ts` | Pin explícito de `algorithms: ["RS256", "RS384", "RS512", "ES256"]`. Defiende contra `alg:none` y RS256→HS256 confusion. Acepta `audience`, `issuer`, `clockTolerance` como opciones. |
| `packages/api-core/src/idp/OidcJwtIdentityProvider.ts` | Pasa `audience` e `issuer` (o `allowedIssuers`) al verificador. Hace `aud`/`iss` mandatorios. Aplica `maxLifetimeSeconds` si está configurado. |
| `packages/api-core/src/idp/abstractions.ts` | `OidcIdentityProvider` añade campos opcionales: `audience`, `allowedIssuers`, `maxLifetimeSeconds`. |

### Phase 2 — Microsoft Entra ID (`@webiny/entra-id`)

| Archivo | Propósito |
|---|---|
| `src/api/features/EntraIdIdp/EntraIdIdentityProvider.ts` | Provider OIDC para Entra ID. Reconoce `login.microsoftonline.com` y legacy `sts.windows.net`. |
| `src/api/features/EntraIdIdp/abstractions.ts` | `EntraIdIdpConfig` (config DI), tipos `EntraIdJwtPayload`, `EntraIdTokenKind`. |
| `src/api/features/EntraIdIdp/feature.ts` | Feature de DI para registrar el provider. |
| `src/api.ts`, `src/index.ts` | Public API. |

**Capacidades:**
- Single-tenant (env `ENTRA_ID_TENANT_ID`) y multi-tenant (env `ENTRA_ID_ALLOWED_TENANTS` con CSV o config `allowedTenantIds`).
- Tokens delegados (usuarios reales con `scp`) y aplicación/M2M (`idtyp=app` o `roles` sin `scp`).
- Validación obligatoria de `tid` contra allow-list (sin esto cualquier tenant Entra autenticaría).
- Enforcement opcional de `requiredScope` (delegated) o `requiredRole` (application).
- `external: true` para usuarios delegados, `external: false` para service principals.
- Tipos de identidad: `admin` (delegated) y `service` (application).

### Phase 3 — API Keys con caducidad

| Archivo | Cambio |
|---|---|
| `packages/api-core/src/features/security/apiKeys/shared/types.ts` | `ApiKey.expiresAt?: string \| null`. Mismo en `CreateApiKeyInput` y `UpdateApiKeyInput`. |
| `packages/api-core/src/features/security/apiKeys/shared/schemas.ts` | Validación zod ISO-8601 con offset, nullable, opcional. |
| `packages/api-core/src/features/security/apiKeys/shared/isApiKeyExpired.ts` *(nuevo)* | Helper puro `isApiKeyExpired(apiKey, now?)`. |
| `packages/api-core/src/features/security/apiKeys/shared/errors.ts` | `ApiKeyExpiredError` con código `ApiKey/Expired`. |
| `packages/api-core/src/features/security/apiKeys/CreateApiKey/CreateApiKeyUseCase.ts` | Persiste `expiresAt` (default `null` = nunca expira). |
| `packages/api-core/src/legacy/security/plugins/apiKeyAuthentication.ts` | Rechaza tokens `wat_*` con `expiresAt` en el pasado. |

### Phase 4 — Audit trail

| Archivo | Propósito |
|---|---|
| `packages/api-core/src/features/security/audit/abstractions.ts` *(nuevo)* | `AuthAuditLogger` abstraction. Tipos `AuthSuccessEvent`, `AuthFailureEvent`, `AuthorizationDenialEvent`. |
| `packages/api-core/src/features/security/audit/AuthAuditLogger.ts` *(nuevo)* | Implementación default que enruta vía `pino` (`info` para success, `warn` para failure/denial). Marca eventos con `audit: true`. |
| `packages/api-core/src/features/security/audit/feature.ts` *(nuevo)* | Feature DI. Override registrando otra implementación de `AuthAuditLogger` para Azure Monitor / Sentinel / SIEM. |

### Phase 5 — Compliance features

| Archivo | Propósito |
|---|---|
| `packages/api-core/src/idp/JtiReplayCache.ts` *(nuevo)* | Detección de replay del claim `jti`. `InMemoryJtiReplayCache` por defecto. Multi-instancia requiere implementación con Redis/DynamoDB. |
| `packages/api-core/src/idp/RevocationCheck.ts` *(nuevo)* | Hook para Continuous Access Evaluation. Devuelve false → token rechazado. Sin implementación default. |
| `packages/api-core/src/idp/requireAuthMethods.ts` *(nuevo)* | Helpers `hasAuthMethod(token, "mfa")`, `requireAuthMethods(token, ["mfa", "hwk"])` para gating MFA / FIDO2 / step-up auth via claim `amr` (RFC 8176). |
| `OidcJwtIdentityProvider.ts` | Integra `JtiReplayCache` y `RevocationCheck` como dependencias opcionales. |

### Tests añadidos

| Archivo | Tests |
|---|---|
| `packages/api-core/src/idp/__tests__/validateTimeClaims.test.ts` | 8 |
| `packages/api-core/src/idp/__tests__/JwtAuthenticator.test.ts` | 5 |
| `packages/api-core/src/idp/__tests__/JtiReplayCache.test.ts` | 4 |
| `packages/api-core/src/idp/__tests__/requireAuthMethods.test.ts` | 8 |
| `packages/api-core/src/features/security/utils/__tests__/verifyJwtUsingJwk.test.ts` | 6 |
| `packages/api-core/src/features/security/audit/__tests__/AuthAuditLogger.test.ts` | 3 |
| `packages/api-core/src/features/security/apiKeys/shared/__tests__/isApiKeyExpired.test.ts` | 6 |
| `packages/entra-id/__tests__/EntraIdIdentityProvider.test.ts` | 21 |
| **Total** | **61** |

---

## 3. Cómo usar en producción

### 3.1. Variables de entorno

Configurar en la Lambda / contenedor que sirve el API GraphQL:

```bash
# Entra ID — App Registration en portal.azure.com
ENTRA_ID_CLIENT_ID=00000000-0000-0000-0000-000000000000      # Application (client) ID
ENTRA_ID_TENANT_ID=11111111-1111-1111-1111-111111111111      # Tenant ID. Opcional: usar "common" para multi-tenant
ENTRA_ID_AUDIENCE=api://webiny-api                           # App ID URI configurada en "Expose an API" (opcional, default = ENTRA_ID_CLIENT_ID)

# Multi-tenant: lista blanca de tenants permitidos (CSV)
ENTRA_ID_ALLOWED_TENANTS=tenant-a-guid,tenant-b-guid,tenant-c-guid

# Logging
WEBINY_API_LOG_LEVEL=info                                    # info muestra audit successes; debug muestra todo
```

### 3.2. Registro del feature en el API handler

En `apps/api/graphql/src/index.ts` (o equivalente), añadir:

```typescript
import { EntraIdIdpFeature, EntraIdIdpConfig } from "@webiny/entra-id/api";
import type { EntraIdIdentity, EntraIdJwtPayload, EntraIdTokenKind } from "@webiny/entra-id/api";

// Map Entra ID claims → Webiny identity
const entraConfig: EntraIdIdpConfig.Interface = {
    allowedTenantIds: process.env.ENTRA_ID_ALLOWED_TENANTS?.split(","),
    audience: process.env.ENTRA_ID_AUDIENCE,
    requiredScope: "Webiny.Access",      // opcional
    requiredRole: "Webiny.Service",      // opcional, solo aplica a M2M
    maxLifetimeSeconds: 3600,            // rechaza tokens con vida > 1h aunque Entra los emita más largos

    getIdentity: (token: EntraIdJwtPayload, kind: EntraIdTokenKind): EntraIdIdentity => {
        if (kind === "application") {
            return {
                id: token.oid!,
                displayName: `service:${token.appid ?? token.oid}`,
                profile: {},
                permissions: [{ name: "*" }]   // o mapear roles → permisos
            };
        }
        return {
            id: token.oid!,
            displayName: token.preferred_username ?? token.name ?? token.oid!,
            profile: {
                email: token.preferred_username,
                firstName: token.given_name,
                lastName: token.family_name
            }
        };
    }
};

// Registrar la feature al construir el contenedor
container.register(EntraIdIdpFeature);
container.registerInstance(EntraIdIdpConfig, entraConfig);
```

### 3.3. Configuración en Azure Portal

En **Microsoft Entra admin center → App registrations → Your app**:

1. **Authentication** → añadir redirect URI del frontend Webiny (`https://your-webiny.example.com/`).
2. **Expose an API** → definir App ID URI (`api://webiny-api`). Añadir scope `Webiny.Access`.
3. **App roles** (para M2M) → crear `Webiny.Service` con member type "Applications".
4. **Token configuration** → configurar token version 2.0 si aún no está.
5. **API permissions** → para llamadas M2M, las apps cliente piden el rol como permission y un admin consiente.

### 3.4. Configurar caducidad de API keys (`wat_*`)

```graphql
mutation CreateApiKey {
  security {
    createApiKey(data: {
      name: "CI deploy key",
      slug: "ci-deploy",
      description: "Used by GitHub Actions",
      permissions: [{ name: "cms.contentEntry" }],
      expiresAt: "2026-12-31T23:59:59Z"
    }) {
      data { id token expiresAt }
    }
  }
}
```

> **Nota:** Para que el campo `expiresAt` esté expuesto vía GraphQL hace falta extender los resolvers en `app-security-access-management` (ver pendientes abajo).

### 3.5. Habilitar JTI replay detection

```typescript
import { InMemoryJtiReplayCache, JtiReplayCache } from "@webiny/api-core/idp";

container.register(InMemoryJtiReplayCache);
// O para multi-instancia, registrar tu propia implementación con Redis/DynamoDB:
// container.registerInstance(JtiReplayCache, new RedisJtiReplayCache(redisClient));
```

### 3.6. Habilitar Continuous Access Evaluation (CAE)

```typescript
import { RevocationCheck } from "@webiny/api-core/idp";

container.registerInstance(RevocationCheck, {
    async isValid(token, rawToken) {
        // Llamar a Microsoft Graph CAE endpoint o consultar lista local
        return await myCAEService.check(token.oid, token.tid);
    }
});
```

### 3.7. Step-up auth (MFA gating)

```typescript
import { requireAuthMethods } from "@webiny/api-core/idp";

const entraConfig: EntraIdIdpConfig.Interface = {
    // ...
    verifyTokenClaims: token => {
        // Forzar MFA para todos los usuarios admin
        requireAuthMethods(token, ["mfa", "hwk"]);   // mfa o hardware key
    }
};
```

---

## 4. Cómo probarlo (tests + validación manual)

### 4.1. Tests unitarios

```bash
# Todo (61 tests)
cd packages/api-core && yarn vitest run src/idp/__tests__/ src/features/security/utils/__tests__/verifyJwtUsingJwk.test.ts src/features/security/audit/__tests__/ src/features/security/apiKeys/shared/__tests__/
cd packages/entra-id && yarn vitest run

# Solo Entra ID (21 tests)
cd packages/entra-id && yarn vitest run

# Solo el TODO crítico cerrado (validación de expiración)
cd packages/api-core && yarn vitest run src/idp/__tests__/validateTimeClaims.test.ts src/idp/__tests__/JwtAuthenticator.test.ts
```

### 4.2. Validación end-to-end con Postman / curl

**Caso 1: Token Entra ID delegado válido**

```bash
# 1. Obtener token de Entra ID con MSAL o az cli
TOKEN=$(az account get-access-token --resource api://webiny-api --query accessToken -o tsv)

# 2. Llamar al GraphQL de Webiny
curl -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"query":"{ security { getCurrentUser { data { id displayName } } } }"}' \
     https://your-webiny.example.com/graphql
```

**Caso 2: Verificar que tokens expirados son rechazados**

Generar un JWT de prueba con `exp` en el pasado usando una App Registration de test, y comprobar que:
- La respuesta es `401 / unauthenticated`.
- El log de Webiny contiene `auth.failure: expired`.

**Caso 3: Verificar tenant pinning multi-tenant**

Si has configurado `ENTRA_ID_ALLOWED_TENANTS=tenant-A`, un token emitido por `tenant-B` debe ser rechazado con `auth.failure` y motivo "tenant ... is not in allow-list".

**Caso 4: API key caducada**

```graphql
# Crea una key que caduque en 1 minuto
mutation { security { createApiKey(data: {
  name: "expiring", slug: "expiring", description: "",
  permissions: [{name: "*"}],
  expiresAt: "2026-04-27T13:00:00Z"
}) { data { token } } } }
```

Esperar el minuto, intentar usar el `wat_...` token, comprobar que devuelve unauthenticated.

### 4.3. Verificar audit logs

```bash
# CloudWatch (AWS) o stdout (local)
aws logs tail /aws/lambda/webiny-api-graphql --filter-pattern '"audit": true'

# Filtrar solo fallos
aws logs tail /aws/lambda/webiny-api-graphql --filter-pattern '"audit": true, "kind": "auth.failure"'
```

Estructura del evento:

```json
{
  "audit": true,
  "kind": "auth.failure",
  "timestamp": "2026-04-27T12:34:56.789Z",
  "mechanism": "jwt",
  "reason": "expired",
  "detail": "exp=1700000000 now=1700003600"
}
```

---

## 5. Pendientes para próximas sesiones de Claude Code

### Prioridad alta — necesarias para producción real

- [ ] **Storage operations DDB**: validar que el adaptador de DynamoDB persista el campo `expiresAt` de API keys. Probablemente requiere añadirlo al schema del entity en `packages/api-core-ddb`.
- [ ] **GraphQL schema/resolvers**: exponer `expiresAt` en los tipos `ApiKey` / mutations `createApiKey` / `updateApiKey` en `app-security-access-management`. Hoy el campo viaja por dominio pero no está en el SDL.
- [ ] **Wire-up del audit logger en hot paths**: registrar eventos desde `JwtAuthenticator`, `OidcJwtIdentityProvider`, `apiKeyAuthentication.ts`. Hoy el `AuthAuditLogger` está disponible pero no es invocado automáticamente — hay que inyectarlo y emitir eventos en cada punto de éxito/fallo de auth.
- [ ] **UI de admin para Entra ID**: clonar la pantalla `Auth0LoginScreen.tsx` de `@webiny/auth0` para soportar el flujo Authorization Code + PKCE de Entra ID en el CMS Admin. Usar `@azure/msal-browser`.
- [ ] **UI de gestión de caducidad de API keys**: añadir un date picker `expiresAt` en `app-security-access-management` para crear/editar.

### Prioridad media — endurecimiento adicional

- [ ] **Implementación Redis/DynamoDB de `JtiReplayCache`**: el default in-memory solo protege en single-process. Para Lambda multi-instancia hace falta backing distribuido.
- [ ] **Implementación CAE real con Microsoft Graph**: subscribirse a webhooks de revocación, mantener lista local invalidada. Cf. https://learn.microsoft.com/en-us/entra/identity-platform/app-resilience-continuous-access-evaluation
- [ ] **Rotación de API keys**: comando `rotateApiKey` que genere nuevo token, marque el anterior con `rotatedAt` y un período de gracia configurable.
- [ ] **Notificación de caducidad próxima**: tarea programada que envíe email a `createdBy` 7/3/1 días antes de `expiresAt`.
- [ ] **Tests de integración** (no solo unitarios): mockear el endpoint OIDC y JWKS de Entra ID, ejercitar el flujo completo `Bearer token → IdentityData → permisos`.

### Prioridad baja — nice to have

- [ ] **Soporte token version 1.0**: hoy estamos en 2.0; algunos tenants legacy pueden tener apps con v1. La validación ya acepta `sts.windows.net` como issuer pero no se ha probado end-to-end con tokens v1.
- [ ] **Federación de claims a permisos Webiny** vía mapping table en config: hoy se hace ad-hoc en `getIdentity`.
- [ ] **Métricas Prometheus / CloudWatch** para tasa de rechazo por motivo (`expired`, `invalid_audience`, etc.) — útil para alertas.
- [ ] **Rate limiting por identidad** (no existe hoy).
- [ ] **Tests de carga** sobre `JwksCache` para verificar que no genera tormentas de fetch hacia Microsoft.
- [ ] **Documentación** específica del ciclo de vida de tokens en Webiny (cookie `wby-id-token` vs Bearer header) y cómo encaja con Entra ID refresh tokens.

### Bugs preexistentes detectados (no introducidos por este cambio)

- `packages/api-core/src/legacy/wcp/LegacyWcpContext.ts` — múltiples errores `TS2339` (propiedades inexistentes en `IWcpContext`).
- `packages/api-core/src/legacy/wcp/context.ts` — error `TS7006` con parámetro implícito `any`, y `TS2554` con número de argumentos.
- `packages/api-core/src/features/security/apiKeys/shared/errors.ts` — warnings `TS4112: 'override' modifier on class without parent`. No es nuevo, pero conviene limpiar.
- `yarn webiny sync-dependencies` falla en este entorno por `@webiny/cli-core` no compilado. Hay que ejecutar `yarn build -p @webiny/cli` antes.

---

## 6. Referencias técnicas

### Documentación Microsoft

- [OpenID Connect on Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc)
- [Access token claims reference (oid, tid, scp, roles, idtyp)](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)
- [Configurable Token Lifetimes](https://learn.microsoft.com/en-us/entra/identity-platform/configurable-token-lifetimes)
- [OAuth 2.0 Client Credentials (M2M)](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow)
- [OAuth 2.0 Authorization Code + PKCE](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)
- [Continuous Access Evaluation](https://learn.microsoft.com/en-us/entra/identity-platform/app-resilience-continuous-access-evaluation)

### Estándares

- [RFC 7519 — JSON Web Token](https://datatracker.ietf.org/doc/html/rfc7519)
- [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)
- [RFC 8176 — Authentication Method Reference Values (`amr`)](https://datatracker.ietf.org/doc/html/rfc8176)

### Cumplimiento

- [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [OWASP OAuth2 Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html)

---

## 7. Configuración mínima de seguridad recomendada

| Control | Recomendado | Cómo configurarlo |
|---|---|---|
| Algoritmo de firma | RS256 | Default tras este commit |
| Audience validation | Mandatorio | Default tras este commit |
| Issuer validation | Mandatorio | Default tras este commit |
| Tenant pinning (Entra) | Allow-list explícita | `ENTRA_ID_ALLOWED_TENANTS` |
| Access token TTL | ≤ 1h (15-30 min ideal) | `maxLifetimeSeconds: 1800` en config |
| Clock tolerance | 30s | Default; configurable |
| API key TTL | ≤ 90 días | `expiresAt` al crear |
| MFA en endpoints sensibles | Sí | `requireAuthMethods(token, "mfa")` |
| JTI replay protection | Sí (con Redis en multi-instancia) | Registrar `JtiReplayCache` |
| Audit logging | Sí | Default; redirigir a SIEM en producción |
