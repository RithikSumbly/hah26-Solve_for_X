import type { Principal } from "./auth.ts";
import type { Service } from "./service.ts";

/**
 * The tenant router stub. `buildApp` reaches the service for a request through `serviceFor(principal)`, which returns the one
 * service there is. The tenants feature replaces this with a router that holds one service (its own database, keys and ledger)
 * per tenant, so isolation is by construction and no core route changes. The dashboard routes (`dashboard.ts`) read the
 * database they were given at registration; a router that serves several tenants builds one set per tenant.
 */
export class TenantRouter {
  private readonly one: Service;
  constructor(svc: Service) {
    this.one = svc;
  }

  serviceFor(_p?: Principal | null): Service {
    return this.one;
  }

  all(): Service[] {
    return [this.one];
  }
}
