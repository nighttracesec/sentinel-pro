import crypto from "node:crypto";
import { getSupabaseAdmin } from "@/lib/admin";
import { createClient as createSupabaseServer } from "@/utils/supabase/server";
import { normalizeGroupName } from "@/lib/groups/group-name";
import { getRepositoryScanGroupScope } from "@/lib/scanner/repository_scan_service";

export type GroupPermission = "VIEW_GROUP" | "VIEW_REPOSITORIES" | "VIEW_RESULTS" | "START_SCANS" | "USE_INTEGRATIONS" | "VIEW_ACTIVITY" | "VIEW_SCAN_DETAILS" | "MANAGE_MEMBERS";
export const DEFAULT_GROUP_PERMISSIONS: GroupPermission[] = ["VIEW_GROUP","VIEW_REPOSITORIES","VIEW_RESULTS","START_SCANS","VIEW_ACTIVITY"];

function unwrap(value: unknown): Record<string, unknown> | null {
  const item = Array.isArray(value) ? value[0] : value;
  return item && typeof item === "object" ? item as Record<string, unknown> : null;
}

export async function authenticatedSupabaseUser() {
  const supabase = await createSupabaseServer();
  const { data, error } = await supabase.auth.getUser();
  if (error || !data.user) return null;
  return { id: data.user.id, email: data.user.email ?? null };
}

export async function createGroup(actorId: string, rawName: unknown) {
  const normalized = normalizeGroupName(rawName);
  if (!normalized.ok) return { ok: false as const, code: normalized.reason, status: 400 };
  const { data, error } = await getSupabaseAdmin().rpc("create_collaboration_group", {
    p_actor: actorId, p_name: normalized.value,
  });
  if (error) throw new Error(`create_collaboration_group failed: ${error.message}`);
  const result = unwrap(data);
  return result ? { ...result, status: result.ok === true ? 201 : result.code === "GROUP_LIMIT" ? 409 : 403 } : { ok: false, code: "INVALID_RESPONSE", status: 503 };
}

export async function listGroups(actorId: string) {
  const db = getSupabaseAdmin();
  const [owned, memberships] = await Promise.all([
    db.from("collaboration_groups").select("id,name,owner_id,billing_owner_id,status,created_at,updated_at").eq("owner_id", actorId).eq("status", "ACTIVE").order("created_at", { ascending: false }),
    db.from("collaboration_group_members").select("group_id,role,permissions,collaboration_groups(id,name,owner_id,billing_owner_id,status,created_at,updated_at)").eq("user_id", actorId).eq("status", "ACTIVE"),
  ]);
  if (owned.error || memberships.error) throw new Error("Unable to load collaboration groups");
  const groups = new Map<string, Record<string, unknown>>();
  for (const group of owned.data ?? []) groups.set(group.id, { ...group, role: "OWNER", permissions: ["*"] });
  for (const row of memberships.data ?? []) {
    const group = row.collaboration_groups as unknown as Record<string, unknown> | null;
    if (group && group.status === "ACTIVE") groups.set(String(group.id), { ...group, role: row.role, permissions: row.permissions });
  }
  return [...groups.values()];
}

export async function getGroupAccess(actorId: string, groupId: string, required?: GroupPermission) {
  const db = getSupabaseAdmin();
  const { data: group, error } = await db.from("collaboration_groups").select("id,name,owner_id,billing_owner_id,status,created_at,updated_at").eq("id", groupId).eq("status", "ACTIVE").maybeSingle();
  if (error) throw new Error("Group lookup failed");
  if (!group) return null;
  if (group.owner_id === actorId) return { group, role: "OWNER", permissions: ["*"] as string[] };
  const { data: member, error: memberError } = await db.from("collaboration_group_members").select("role,permissions").eq("group_id", groupId).eq("user_id", actorId).eq("status", "ACTIVE").maybeSingle();
  if (memberError) throw new Error("Membership lookup failed");
  const permissions = (member?.permissions ?? []) as string[];
  if (!member || (required && !permissions.includes(required))) return null;
  return { group, role: member.role, permissions };
}

function invitationKey() {
  const encoded = process.env.GROUP_INVITATION_ENCRYPTION_KEY;
  if (!encoded) throw new Error("GROUP_INVITATION_ENCRYPTION_KEY is not configured");
  const key = Buffer.from(encoded, "base64");
  if (key.length !== 32) throw new Error("GROUP_INVITATION_ENCRYPTION_KEY must be base64-encoded 32-byte key");
  return key;
}

function encryptInvitation(token: string) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", invitationKey(), nonce);
  const body = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  return [nonce, cipher.getAuthTag(), body].map((value) => value.toString("base64url")).join(".");
}

function decryptInvitation(value: string) {
  const [nonce, tag, body] = value.split(".").map((part) => Buffer.from(part, "base64url"));
  if (!nonce || !tag || !body) throw new Error("Invitation ciphertext is malformed");
  const decipher = crypto.createDecipheriv("aes-256-gcm", invitationKey(), nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString("utf8");
}

export async function createGroupInvitation(actorId: string, groupId: string) {
  const access = await getGroupAccess(actorId, groupId, "MANAGE_MEMBERS");
  if (!access) return { ok: false as const, status: 403, code: "FORBIDDEN" };
  const token = crypto.randomBytes(32).toString("base64url");
  const db = getSupabaseAdmin();
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
  const { data: rpcData, error } = await db.rpc("rotate_group_invitation", { p_actor: actorId, p_group: groupId, p_token_hash: crypto.createHash("sha256").update(token).digest("hex"), p_ciphertext: encryptInvitation(token), p_expires_at: expiresAt });
  if (error) throw new Error("Unable to create group invitation");
  const result = unwrap(rpcData);
  if (!result || result.ok !== true || typeof result.invitation_id !== "string") return { ok: false as const, status: result?.code === "FORBIDDEN" ? 403 : 409, code: String(result?.code ?? "INVITATION_CREATE_FAILED") };
  const data = { id: result.invitation_id, expires_at: expiresAt, created_at: new Date().toISOString() };
  const origin = (process.env.NEXT_PUBLIC_APP_URL ?? "https://sentinel-psi-nine.vercel.app").replace(/\/$/, "");
  return { ok: true as const, status: 201, invitation: { ...data, url: `${origin}/invite?token=${encodeURIComponent(token)}` } };
}

export async function getReusableInvitation(actorId: string, groupId: string) {
  if (!(await getGroupAccess(actorId, groupId, "MANAGE_MEMBERS"))) return { ok: false as const, status: 403, code: "FORBIDDEN" };
  const { data, error } = await getSupabaseAdmin().from("collaboration_invitations").select("id,token_ciphertext,expires_at,created_at").eq("group_id", groupId).is("revoked_at", null).gt("expires_at", new Date().toISOString()).order("created_at", { ascending: false }).limit(1).maybeSingle();
  if (error) throw new Error("Unable to load group invitation");
  if (!data) return { ok: false as const, status: 404, code: "INVITATION_NOT_FOUND" };
  if (!data.token_ciphertext) return { ok: false as const, status: 409, code: "INVITATION_REGENERATE_REQUIRED" };
  const token = decryptInvitation(data.token_ciphertext);
  const origin = (process.env.NEXT_PUBLIC_APP_URL ?? "https://sentinel-psi-nine.vercel.app").replace(/\/$/, "");
  return { ok: true as const, status: 200, invitation: { id: data.id, expires_at: data.expires_at, url: `${origin}/invite?token=${encodeURIComponent(token)}` } };
}

export async function requestGroupAccess(actorId: string, token: string) {
  if (!/^[A-Za-z0-9_-]{40,64}$/.test(token)) return { ok: false as const, status: 400, code: "INVITATION_INVALID" };
  const hash = crypto.createHash("sha256").update(token).digest("hex");
  const { data, error } = await getSupabaseAdmin().rpc("request_group_access", { p_actor: actorId, p_token_hash: hash });
  if (error) throw new Error("Access request failed");
  const result = unwrap(data);
  return result ? { ...result, status: result.ok === true ? 201 : result.code === "GITHUB_IDENTITY_REQUIRED" ? 403 : 409 } : { ok: false, status: 503, code: "INVALID_RESPONSE" };
}

export async function getOwnGitHubId(actorId: string) {
  const { data, error } = await getSupabaseAdmin().rpc("verified_github_identity", { p_user: actorId });
  if (error) throw new Error("Unable to resolve verified GitHub identity");
  const identity = unwrap(data);
  const id = Number(identity?.github_id);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

export async function decideGroupAccessRequest(actorId: string, requestId: string, approve: boolean) {
  const { data, error } = await getSupabaseAdmin().rpc("decide_group_access_request", { p_actor: actorId, p_request: requestId, p_approve: approve });
  if (error) throw new Error("Access decision failed");
  const result = unwrap(data);
  return result ? { ...result, status: result.ok === true ? 200 : result.code === "FORBIDDEN" ? 403 : result.code === "MEMBER_LIMIT" ? 409 : 404 } : { ok: false, status: 503, code: "INVALID_RESPONSE" };
}

export async function resolveGroupScanContext(actorId: string, groupId: string, repositoryId: string) {
  const { data, error } = await getSupabaseAdmin().rpc("resolve_group_scan_context", { p_actor: actorId, p_group: groupId, p_repository: repositoryId });
  if (error) throw new Error("Group scan authorization unavailable");
  return unwrap(data);
}

export type GroupRepositoryPermission = "VIEW_REPOSITORY" | "VIEW_SCAN_RESULTS" | "START_SCANS" | "VIEW_ACTIVITY" | "USE_INTEGRATIONS";

export async function groupRepositoryPermissionAllowed(actorId: string, groupId: string, repositoryId: string, permission: GroupRepositoryPermission) {
  const { data, error } = await getSupabaseAdmin().rpc("group_repository_permission_allowed", {
    p_actor: actorId, p_group: groupId, p_repository: repositoryId, p_permission: permission,
  });
  if (error) throw new Error("Repository authorization unavailable");
  return data === true;
}

export async function getGroupMemberRepositoryPermissions(actorId: string, groupId: string, memberId: string, repositoryId: string) {
  const access = await getGroupAccess(actorId, groupId, "MANAGE_MEMBERS");
  if (!access || access.role !== "OWNER") return { ok: false as const, status: 403, code: "FORBIDDEN" };
  const db = getSupabaseAdmin();
  const [member, repository, row] = await Promise.all([
    db.from("collaboration_group_members").select("user_id,permissions,status").eq("group_id", groupId).eq("user_id", memberId).eq("status", "ACTIVE").maybeSingle(),
    db.from("collaboration_group_repositories").select("repository_id").eq("group_id", groupId).eq("repository_id", repositoryId).maybeSingle(),
    db.from("collaboration_group_repository_permissions").select("permissions,updated_at").eq("group_id", groupId).eq("user_id", memberId).eq("repository_id", repositoryId).maybeSingle(),
  ]);
  if (member.error || repository.error || row.error) throw new Error("Unable to load repository permissions");
  if (!member.data || !repository.data) return { ok: false as const, status: 404, code: "MEMBER_OR_REPOSITORY_NOT_FOUND" };
  return { ok: true as const, status: 200, permissions: row.data?.permissions ?? [], inherited: member.data.permissions, explicitlyConfigured: !!row.data, updatedAt: row.data?.updated_at ?? null };
}

export async function setGroupMemberRepositoryPermissions(actorId: string, groupId: string, memberId: string, repositoryId: string, permissions: unknown) {
  const allowed = new Set<GroupRepositoryPermission>(["VIEW_REPOSITORY","VIEW_SCAN_RESULTS","START_SCANS","VIEW_ACTIVITY","USE_INTEGRATIONS"]);
  if (!Array.isArray(permissions) || permissions.length > allowed.size || permissions.some((value) => typeof value !== "string" || !allowed.has(value as GroupRepositoryPermission)) || new Set(permissions).size !== permissions.length) {
    return { ok: false as const, status: 400, code: "INVALID_PERMISSIONS" };
  }
  const { data, error } = await getSupabaseAdmin().rpc("set_group_member_repository_permissions", {
    p_actor: actorId, p_group: groupId, p_member: memberId, p_repository: repositoryId, p_permissions: permissions,
  });
  if (error) throw new Error("Repository permissions update failed");
  const result = unwrap(data);
  return result ? { ...result, status: result.ok === true ? 200 : result.code === "FORBIDDEN" ? 403 : result.code === "MEMBER_NOT_FOUND" ? 404 : 400 } : { ok: false, status: 503, code: "INVALID_RESPONSE" };
}

export async function revokeGroupMember(actorId: string, groupId: string, memberId: string) {
  const { data, error } = await getSupabaseAdmin().rpc("revoke_group_member", { p_actor: actorId, p_group: groupId, p_member: memberId });
  if (error) throw new Error("Member revocation failed");
  const result = unwrap(data);
  return result ? { ...result, status: result.ok === true ? 200 : result.code === "FORBIDDEN" ? 403 : 404 } : { ok: false, status: 503, code: "INVALID_RESPONSE" };
}

export async function setGroupMemberPermissions(actorId: string, groupId: string, memberId: string, permissions: unknown) {
  const allowed = new Set<GroupPermission>(["VIEW_GROUP","VIEW_REPOSITORIES","VIEW_RESULTS","START_SCANS","USE_INTEGRATIONS","VIEW_ACTIVITY","VIEW_SCAN_DETAILS","MANAGE_MEMBERS"]);
  if (!Array.isArray(permissions) || permissions.length === 0 || permissions.length > allowed.size || permissions.some((value) => typeof value !== "string" || !allowed.has(value as GroupPermission)) || new Set(permissions).size !== permissions.length) {
    return { ok: false as const, status: 400, code: "INVALID_PERMISSIONS" };
  }
  const { data, error } = await getSupabaseAdmin().rpc("set_group_member_permissions", { p_actor: actorId, p_group: groupId, p_member: memberId, p_permissions: permissions });
  if (error) throw new Error("Permission update failed");
  const result = unwrap(data);
  return result ? { ...result, status: result.ok === true ? 200 : result.code === "FORBIDDEN" ? 403 : 404 } : { ok: false, status: 503, code: "INVALID_RESPONSE" };
}

export async function resolveGroupIntegrationContext(groupKey: string, memberKey: string, repositoryId: string) {
  if (!/^scgrp_[A-Za-z0-9_-]{32,64}$/.test(groupKey) || !/^scmem_[A-Za-z0-9_-]{32,64}$/.test(memberKey)) return null;
  const groupHash = crypto.createHash("sha256").update(groupKey).digest("hex");
  const memberHash = crypto.createHash("sha256").update(memberKey).digest("hex");
  const { data, error } = await getSupabaseAdmin().rpc("resolve_group_integration_context", { p_group_key_hash: groupHash, p_member_key_hash: memberHash, p_repository: repositoryId });
  if (error) throw new Error("Group integration authorization unavailable");
  return unwrap(data);
}

export async function resolveGroupScanReadContext(groupKey: string, memberKey: string, repositoryId: string) {
  if (!/^scgrp_[A-Za-z0-9_-]{32,64}$/.test(groupKey) || !/^scmem_[A-Za-z0-9_-]{32,64}$/.test(memberKey)) return null;
  const groupHash = crypto.createHash("sha256").update(groupKey).digest("hex");
  const memberHash = crypto.createHash("sha256").update(memberKey).digest("hex");
  const { data, error } = await getSupabaseAdmin().rpc("resolve_group_scan_read_context", { p_group_key_hash: groupHash, p_member_key_hash: memberHash, p_repository: repositoryId });
  if (error) throw new Error("Group scan result authorization unavailable");
  return unwrap(data);
}

export async function authorizeRepositoryScanRead(input: {
  scanId: string;
  actorId?: string | null;
  groupKey?: string | null;
  memberKey?: string | null;
  repositoryId?: string | null;
}) {
  const scope = await getRepositoryScanGroupScope(input.scanId);
  if (!scope) return null;
  if (input.groupKey || input.memberKey) {
    if (!input.groupKey || !input.memberKey || !input.repositoryId || input.repositoryId !== scope.repository_id) return null;
    const identity = await resolveGroupScanReadContext(input.groupKey, input.memberKey, input.repositoryId);
    if (identity?.ok === true && identity.group_id === scope.group_id && identity.billing_owner_id === scope.owner_id) return scope.owner_id;
    return null;
  }
  if (input.actorId === scope.owner_id) return scope.owner_id;
  if (input.actorId && scope.group_id && scope.repository_id) {
    if (await groupRepositoryPermissionAllowed(input.actorId, scope.group_id, scope.repository_id, "VIEW_SCAN_RESULTS")) return scope.owner_id;
  }
  return null;
}

export async function rotateGroupCredential(actorId: string, groupId: string, label: string) {
  const access = await getGroupAccess(actorId, groupId, "MANAGE_MEMBERS");
  if (!access || access.role !== "OWNER") return { ok: false as const, status: 403, code: "FORBIDDEN" };
  const safeLabel = label.trim().normalize("NFKC");
  if (!safeLabel || safeLabel.length > 80 || /[\u0000-\u001f\u007f-\u009f]/u.test(safeLabel)) return { ok: false as const, status: 400, code: "INVALID_LABEL" };
  const db = getSupabaseAdmin();
  const raw = `scgrp_${crypto.randomBytes(32).toString("base64url")}`;
  const hash = crypto.createHash("sha256").update(raw).digest("hex");
  const { data: rpcData, error } = await db.rpc("create_group_integration_credential", { p_actor: actorId, p_group: groupId, p_key_hash: hash, p_key_prefix: raw.slice(0, 12), p_label: safeLabel });
  if (error) throw new Error("Group credential creation failed");
  const result = unwrap(rpcData);
  if (!result || result.ok !== true || typeof result.credential_id !== "string") return { ok: false as const, status: result?.code === "GROUP_KEY_LIMIT" ? 409 : 403, code: String(result?.code ?? "CREDENTIAL_CREATE_FAILED") };
  const { data } = await db.from("collaboration_group_credentials").select("id,key_prefix,label,created_at").eq("id", result.credential_id).single();
  if (!data) throw new Error("Group credential record not found");
  return { ok: true as const, status: 201, credential: { ...data, token: raw } };
}

export async function issueMemberCredential(actorId: string, groupId: string) {
  const access = await getGroupAccess(actorId, groupId, "USE_INTEGRATIONS");
  if (!access) return { ok: false as const, status: 403, code: "FORBIDDEN" };
  if (!await getOwnGitHubId(actorId)) return { ok: false as const, status: 403, code: "GITHUB_IDENTITY_REQUIRED" };
  const db = getSupabaseAdmin();
  const raw = `scmem_${crypto.randomBytes(32).toString("base64url")}`;
  const hash = crypto.createHash("sha256").update(raw).digest("hex");
  const { data: rpcData, error } = await db.rpc("rotate_member_integration_credential", { p_actor: actorId, p_group: groupId, p_key_hash: hash, p_key_prefix: raw.slice(0, 12) });
  if (error) throw new Error("Member credential creation failed");
  const result = unwrap(rpcData);
  if (!result || result.ok !== true || typeof result.credential_id !== "string") return { ok: false as const, status: 403, code: String(result?.code ?? "CREDENTIAL_CREATE_FAILED") };
  const { data } = await db.from("collaboration_member_credentials").select("id,key_prefix,created_at").eq("id", result.credential_id).single();
  if (!data) throw new Error("Member credential record not found");
  return { ok: true as const, status: 201, credential: { ...data, token: raw } };
}

export async function setGroupRepositories(actorId: string, groupId: string, repositoryIds: string[]) {
  const { data, error } = await getSupabaseAdmin().rpc("set_group_repositories", { p_actor: actorId, p_group: groupId, p_repositories: repositoryIds });
  if (error) throw new Error("Repository sharing update failed");
  const result = unwrap(data);
  return result ? { ...result, status: result.ok === true ? 200 : result.code === "FORBIDDEN" ? 403 : 400 } : { ok: false, status: 503, code: "INVALID_RESPONSE" };
}

export async function revokeGroupCredential(actorId: string, groupId: string, credentialId: string) {
  const { data, error } = await getSupabaseAdmin().rpc("revoke_group_integration_credential", { p_actor: actorId, p_group: groupId, p_credential: credentialId });
  if (error) throw new Error("Group credential revocation failed");
  const result = unwrap(data);
  return result ? { ...result, status: result.ok === true ? 200 : result.code === "FORBIDDEN" ? 403 : 404 } : { ok: false, status: 503, code: "INVALID_RESPONSE" };
}
