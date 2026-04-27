import type { CreatedBy, SecurityPermission } from "~/types/security.js";

export interface ApiKey {
    id: string;
    name: string;
    slug: string;
    description: string;
    token: string;
    permissions: SecurityPermission[];
    createdBy: CreatedBy;
    createdOn: string;
    /**
     * ISO-8601 timestamp at which this API key stops being valid. `null` or `undefined` means the
     * key never expires. Tokens whose `expiresAt` is in the past are rejected at authentication
     * time with `ApiKeyExpiredError`.
     */
    expiresAt?: string | null;
}

export interface CreateApiKeyInput {
    name: string;
    slug: string;
    description: string;
    permissions: SecurityPermission[];
    expiresAt?: string | null;
}

export interface UpdateApiKeyInput {
    name?: string;
    description?: string;
    permissions?: SecurityPermission[];
    expiresAt?: string | null;
}

export interface ListApiKeysInput {
    sort?: string[];
}
