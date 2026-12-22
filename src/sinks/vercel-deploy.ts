import type { Keychain } from "../platform/keychain.ts";
import type { DeployConfig } from "../policy/types.ts";
import { requestJson, withToken } from "./http.ts";
import { VERCEL_API, vercelError } from "./vercel.ts";

/** The Vercel deployment API of `zks deploy`: metadata reads, promote and rollback; never a value. */
export interface VercelDeployContext {
  fetch: typeof fetch;
  keychain: Keychain;
}

type Target = Pick<DeployConfig, "projectId" | "teamId">;

/** The last promote or rollback Vercel ran for a project. */
export interface AliasJob {
  to: string;
  status: string;
  requestedAt: number | null;
}

export interface ProjectState {
  id: unknown;
  accountId: unknown;
  /** Rolling Releases are configured: a promotion then reaches only part of the visitors. */
  rolling: boolean;
  /** The production deployment; serving is false while Vercel says visitors do not (all) get it. */
  production: { id: string; serving: boolean } | null;
  job: AliasJob | null;
}

export interface DeploymentState {
  id: unknown;
  url: unknown;
  projectId: unknown;
  target: unknown;
  readyState: unknown;
}

async function call(ctx: VercelDeployContext, target: Target, method: "GET" | "POST", path: string, query: Record<string, string> = {}): Promise<Record<string, any>> {
  const url = `${VERCEL_API}${path}?${new URLSearchParams({ ...query, teamId: target.teamId })}`;
  const res = await withToken(ctx.keychain, "vercel", (token) =>
    requestJson(ctx.fetch, "vercel", method, url, { authorization: `Bearer ${token}` }, method === "POST" ? {} : undefined),
  );
  if (!res.ok) throw vercelError(res, target);
  return (res.body ?? {}) as Record<string, any>;
}

/** rollbackInfo=true: without it Vercel always answers lastAliasRequest null. */
export async function readProject(ctx: VercelDeployContext, target: Target): Promise<ProjectState> {
  const body = await call(ctx, target, "GET", `/v9/projects/${target.projectId}`, { rollbackInfo: "true" });
  const production = body.targets?.production;
  const job = body.lastAliasRequest;
  return {
    id: body.id,
    accountId: body.accountId,
    rolling: Boolean(body.rollingRelease),
    production: typeof production?.id === "string" ? { id: production.id, serving: !["STAGED", "ROLLING"].includes(production.readySubstate) } : null,
    job: typeof job?.toDeploymentId === "string" ? { to: job.toDeploymentId, status: String(job.jobStatus), requestedAt: typeof job.requestedAt === "number" ? job.requestedAt : null } : null,
  };
}

export async function readDeployment(ctx: VercelDeployContext, target: Target, host: string): Promise<DeploymentState> {
  const { id, url, projectId, target: environment, readyState } = await call(ctx, target, "GET", `/v13/deployments/${host}`);
  return { id, url, projectId, target: environment, readyState };
}

/** Points production at a deployment that was never published. */
export async function promote(ctx: VercelDeployContext, target: Target, deployment: string): Promise<void> {
  await call(ctx, target, "POST", `/v10/projects/${target.projectId}/promote/${deployment}`);
}

/** Points production back at a deployment that was published before (Vercel does not promote one twice). */
export async function rollback(ctx: VercelDeployContext, target: Target, deployment: string): Promise<void> {
  await call(ctx, target, "POST", `/v1/projects/${target.projectId}/rollback/${deployment}`);
}
