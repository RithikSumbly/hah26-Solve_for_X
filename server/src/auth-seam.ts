/**
 * The seams the identity feature (and any later credential type) plugs into without editing app.ts or service.ts:
 * extra authentication providers, a step-up policy, and CSRF-style checks on unsafe methods. With nothing registered the
 * behaviour is exactly what it was: API keys are the only credential, there is no step-up, and nothing is checked.
 */
import type { FastifyRequest } from "fastify";
import type { AuthProvider, StepUpAction, StepUpPolicy, StepUpResult } from "./features/runtime.ts";
import type { Principal } from "./auth.ts";

export type { AuthProvider, StepUpAction, StepUpPolicy, StepUpResult };

/** How the refusal names each action when no step-up policy is running. */
const STEPUP_WHAT: Record<string, string> = {
  "approval.issue": "Approving", "rule.enforce": "Moving a rule to enforce", "rule.restore": "Restoring a rule",
  "correlation.approve": "Approving a correlation rule", "correlation.activate": "Activating a correlation rule",
  "automation.contain": "Approving a containment", "automation.release": "Approving a release", "automation.resume": "Turning the automation kill switch off",
};

/**
 * Asked when an approval token is presented: is the credential that issued it still good? A credential feature answers for the
 * references it minted (a session's, which no api_keys row backs). null: not yours, the core checks the key row as before.
 */
export type ApproverCheck = (approverRef: string, approverPerson: string | null) => { ok: true } | { ok: false; message: string } | null;

export class AuthSeam {
  readonly providers: AuthProvider[] = [];
  private policy: StepUpPolicy | null = null;
  readonly unsafeChecks: ((req: FastifyRequest) => void | Promise<void>)[] = [];
  private approver: ApproverCheck | null = null;
  /**
   * Whether anyone is signed up as a person (a table the identity feature owns). The core asks the database itself, so the answer does
   * not depend on that feature having loaded: a held identity feature must not turn into "no step-up needed".
   */
  humansExist: () => boolean = () => false;

  setApproverCheck(f: ApproverCheck): void {
    if (this.approver) throw new Error("An approver check is already installed.");
    this.approver = f;
  }

  approverCheck(ref: string, person: string | null): ReturnType<ApproverCheck> {
    return this.approver ? this.approver(ref, person) : null;
  }

  registerProvider(p: AuthProvider): void {
    if (this.providers.some((x) => x.name === p.name)) throw new Error(`An auth provider named ${p.name} is already registered.`);
    this.providers.push(p);
  }

  setStepUpPolicy(p: StepUpPolicy): void {
    if (this.policy) throw new Error("A step-up policy is already installed.");
    this.policy = p;
  }

  get hasStepUpPolicy(): boolean {
    return !!this.policy;
  }

  /**
   * With a policy installed the policy answers. With none, a fresh service (no person, sessions not required) passes, as before; but
   * once people exist, or the operator required sessions, a missing policy means the identity feature is held and the answer is a
   * refusal, never an allowance (security pass 7, F5).
   */
  async stepUp(action: StepUpAction, p: Principal, info: { ruleId: string; req: FastifyRequest }): Promise<StepUpResult> {
    if (this.policy) return this.policy(action, p, info);
    const required = /^(1|true|yes|on)$/i.test(process.env.MITHRIDATE_F_IDENTITY_REQUIRE_SESSIONS ?? "");
    if (required || this.humansExist()) {
      return { ok: false, status: 503, code: "identity_required", message: `Not available. ${STEPUP_WHAT[action] ?? "This action"} needs the identity feature (people confirm with a passkey), and it is not running. An operator reads the reason at GET /v1/status and restores it.` };
    }
    return { ok: true };
  }
}
