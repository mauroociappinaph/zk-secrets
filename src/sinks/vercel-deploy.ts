import type { Keychain } from "../platform/keychain.ts";
import type { DeployConfig } from "../policy/types.ts";
import { requestJson, withToken } from "./http.ts";
import { SinkError } from "./types.ts";
import { VERCEL_API, vercelError } from "./vercel.ts";

/** The Vercel deployment API of `zks deploy`: metadata reads, promote and rollback; never a value. */
export interface VercelDeployContext {
  fetch: typeof fetch;
  keychain: Keychain;
}

type Target = Pick<DeployConfig, "projectId" | "teamId" | "domain">;

/** The last promote or rollback asked for a project. It never says what is live, only that someone asked. */
export interface AliasJob {
  to: string;
  type: string;
  status: string;
  requestedAt: number | null;
}

export interface ProjectState {
  id: unknown;
  accountId: unknown;
  /** Rolling Releases are configured: a promotion then reaches only part of the visitors. */
  rolling: boolean;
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
  const job = body.lastAliasRequest;
  return {
    id: body.id,
    accountId: body.accountId,
    rolling: Boolean(body.rollingRelease),
    job: typeof job?.toDeploymentId === "string" ? { to: job.toDeploymentId, type: job.type === "rollback" ? "rollback" : "promotion", status: String(job.jobStatus), requestedAt: typeof job.requestedAt === "number" ? job.requestedAt : null } : null,
  };
}

/** A production domain of this project: verified, no redirect, no branch or custom environment. */
export async function isProductionDomain(ctx: VercelDeployContext, target: Target): Promise<boolean> {
  const body = await call(ctx, target, "GET", `/v9/projects/${target.projectId}/domains/${target.domain}`).catch((error: unknown) => {
    if (error instanceof SinkError && error.status === 404) return null;
    throw error;
  });
  return body !== null && body.name === target.domain && body.projectId === target.projectId && body.verified === true && !body.redirect && !body.gitBranch && !body.customEnvironmentId;
}

/**
 * What visitors of the domain get: the deployment its alias points to, or null when it has none yet.
 * Nothing else Vercel answers is used for that. Anything unclear is an error, never a guess.
 */
export async function readLive(ctx: VercelDeployContext, target: Target): Promise<string | null> {
  let body: Record<string, any>;
  try {
    body = await call(ctx, target, "GET", `/v4/aliases/${target.domain}`);
  } catch (error) {
    if (error instanceof SinkError && error.status === 404) return null;
    throw error;
  }
  if (body.deploymentId === null) return null;
  if (body.alias !== target.domain || body.projectId !== target.projectId || !isDeploymentId(body.deploymentId)) {
    throw new SinkError("production_unknown", `Vercel does not say which version of project ${target.projectId} is live at ${target.domain}; check the domain in Vercel`);
  }
  return body.deploymentId;
}

/** The id goes into API paths and messages, so its form is checked. */
export function isDeploymentId(id: unknown): id is string {
  return typeof id === "string" && /^dpl_[A-Za-z0-9_]{1,95}$/.test(id);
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
