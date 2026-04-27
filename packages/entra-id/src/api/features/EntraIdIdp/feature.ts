import { createFeature } from "@webiny/feature/api";
import { EntraIdIdentityProvider } from "./EntraIdIdentityProvider.js";

export const EntraIdIdpFeature = createFeature({
    name: "EntraIdIdp",
    register(container) {
        container.register(EntraIdIdentityProvider).inSingletonScope();
    }
});
