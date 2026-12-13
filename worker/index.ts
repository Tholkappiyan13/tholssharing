import { betterAuth } from "better-auth";
import type { D1Database, R2Bucket } from "@cloudflare/workers-types";

interface Env {
  DB: D1Database;
  FILES: R2Bucket;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  OWNER_SETUP_SECRET: string;
}

const MAX_FILE_SIZE = 10 * 1024 * 1024;
const ALLOWED_TYPES = new Set([
  "application/pdf",
  "image/jpeg",
  "image/png",
  "text/plain",
]);

function jsonError(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

function safeFileName(value: string): string {
  // Preserve the user's original spelling and Unicode characters; only neutralize
  // path separators and control characters that are unsafe in filenames.
  const cleaned = value.replace(/[\\/]/g, "_").replace(/[\u0000-\u001F\u007F]/g, "_").trim();
  return (cleaned || "upload").slice(0, 180);
}

function constantTimeEqual(left: string, right: string): boolean {
  const length = Math.max(left.length, right.length);
  let difference = left.length ^ right.length;
  for (let index = 0; index < length; index += 1) {
    difference |= (left.charCodeAt(index) || 0) ^ (right.charCodeAt(index) || 0);
  }
  return difference === 0;
}

async function cleanupExpiredTemporaryFiles(env: Env): Promise<number> {
  const expired = await env.DB.prepare(
    "SELECT id, owner_id, r2_object_key FROM vault_files WHERE storage_type = 'temporary' AND status IN ('active', 'expired', 'deleting') AND expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now') LIMIT 100",
  ).all<{id:string;owner_id:string;r2_object_key:string}>();
  let deleted = 0;
  for (const row of expired.results ?? []) {
    await env.DB.prepare("UPDATE vault_files SET status = 'deleting', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ? AND storage_type = 'temporary'").bind(row.id).run();
    await env.FILES.delete(row.r2_object_key);
    await env.DB.prepare("DELETE FROM vault_files WHERE id = ? AND storage_type = 'temporary' AND status = 'deleting'").bind(row.id).run();
    await recordAudit(env, row.owner_id, "temporary_file.expired_deleted", row.id);
    deleted += 1;
  }
  return deleted;
}

function createAuth(env: Env) {
  return betterAuth({
    database: env.DB,
    secret: env.BETTER_AUTH_SECRET,
    baseURL: env.BETTER_AUTH_URL,
    trustedOrigins: [env.BETTER_AUTH_URL],
    emailAndPassword: {
      enabled: true,
      disableSignUp: false,
      minPasswordLength: 12,
      maxPasswordLength: 128,
    },
    advanced: {
      useSecureCookies: true,
      ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] },
    },
  });
}

async function recordAudit(
  env: Env,
  ownerId: string,
  eventType: string,
  resourceId: string,
): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO audit_events (id, owner_id, actor_user_id, event_type, resource_type, resource_id) VALUES (?, ?, ?, ?, 'file', ?)",
  ).bind(crypto.randomUUID(), ownerId, ownerId, eventType, resourceId).run();
}

export default {
  async scheduled(_controller: { cron: string }, env: Env, _ctx: { waitUntil(promise: Promise<unknown>): void }): Promise<void> {
    await cleanupExpiredTemporaryFiles(env);
  },

  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      try {
        await env.DB.prepare("SELECT 1").first();
        return Response.json({ ok: true, service: "tholsvault-api", status: "storage-foundation", database: "connected" });
      } catch {
        return jsonError("Database unavailable", 503);
      }
    }

    if (url.pathname === "/api/auth/sign-up/email") {
      return jsonError("Public registration is disabled", 404);
    }

    if (url.pathname === "/api/owner/setup") {
      if (request.method !== "POST") return jsonError("Method not allowed", 405);
      if (!env.OWNER_SETUP_SECRET || !env.BETTER_AUTH_SECRET || !env.BETTER_AUTH_URL) {
        return jsonError("Owner setup is not configured", 503);
      }
      const suppliedSecret = request.headers.get("x-owner-setup-secret") ?? "";
      if (!constantTimeEqual(suppliedSecret, env.OWNER_SETUP_SECRET)) {
        return jsonError("Invalid setup credentials", 401);
      }
      const contentLength = Number(request.headers.get("content-length") ?? "0");
      if (contentLength > 8_192) return jsonError("Request too large", 413);

      let body: { name?: unknown; email?: unknown; password?: unknown };
      try {
        body = await request.json();
      } catch {
        return jsonError("Invalid JSON body", 400);
      }
      if (
        typeof body.name !== "string" || typeof body.email !== "string" ||
        typeof body.password !== "string" || body.name.trim().length < 1 ||
        body.name.length > 100 || body.email.length > 254 ||
        body.password.length < 12 || body.password.length > 128
      ) return jsonError("Provide a valid name, email and a password of 12–128 characters", 400);

      try {
        const existing = await env.DB.prepare("SELECT id FROM user LIMIT 1").first<{ id: string }>();
        if (existing) return jsonError("Owner account has already been created", 409);
        const lock = await env.DB.prepare("INSERT OR IGNORE INTO owner_setup_lock (id) VALUES ('owner')").run();
        if (lock.meta.changes !== 1) return jsonError("Owner setup has already been claimed", 409);

        const response = await createAuth(env).api.signUpEmail({
          body: { name: body.name.trim(), email: body.email.trim().toLowerCase(), password: body.password },
          headers: request.headers,
          asResponse: true,
        });
        if (!response.ok) {
          const user = await env.DB.prepare("SELECT id FROM user LIMIT 1").first<{ id: string }>();
          if (!user) await env.DB.prepare("DELETE FROM owner_setup_lock WHERE id = 'owner'").run();
        }
        return response;
      } catch {
        const user = await env.DB.prepare("SELECT id FROM user LIMIT 1").first<{ id: string }>();
        if (!user) await env.DB.prepare("DELETE FROM owner_setup_lock WHERE id = 'owner'").run();
        return jsonError("Owner setup failed. Check the deployment logs and try again.", 500);
      }
    }

    if (url.pathname.startsWith("/api/vault/")) {
      if (!env.BETTER_AUTH_SECRET || !env.BETTER_AUTH_URL) {
        return jsonError("Authentication is not configured", 503);
      }
      const session = await createAuth(env).api.getSession({ headers: request.headers });
      if (!session?.user) return jsonError("Authentication required", 401);
      const ownerId = session.user.id;

      if (url.pathname === "/api/vault/me" && request.method === "GET") {
        return Response.json({
          user: { id: session.user.id, name: session.user.name, email: session.user.email },
          access: "owner",
        });
      }

      if (url.pathname === "/api/vault/temporary" && request.method === "GET") {
        try {
          const result = await env.DB.prepare(
            "SELECT id, file_name, category, mime_type, size_bytes, created_at, expires_at FROM vault_files WHERE owner_id = ? AND storage_type = 'temporary' AND status = 'active' AND expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now') ORDER BY expires_at ASC LIMIT 200",
          ).bind(ownerId).all();
          return Response.json({ files: result.results ?? [] });
        } catch { return jsonError("Unable to list temporary files", 500); }
      }

      if (url.pathname === "/api/vault/temporary" && request.method === "POST") {
        const contentLength = Number(request.headers.get("content-length") ?? "0");
        if (contentLength > MAX_FILE_SIZE + 128 * 1024) return jsonError("File exceeds the 10 MB limit", 413);
        let form: FormData;
        try { form = await request.formData(); } catch { return jsonError("Expected a multipart file upload", 400); }
        const file = form.get("file");
        const expiryHours = Number(form.get("expiryHours"));
        if (!(file instanceof File) || file.size < 1) return jsonError("Choose a non-empty file", 400);
        if (file.size > MAX_FILE_SIZE) return jsonError("File exceeds the 10 MB limit", 413);
        if (!ALLOWED_TYPES.has(file.type)) return jsonError("Only PDF, JPG, PNG and TXT files are allowed", 415);
        if (![1, 24, 72, 168, 720].includes(expiryHours)) return jsonError("Choose a valid expiry period", 400);
        const id = crypto.randomUUID();
        const objectKey = `owners/${ownerId}/temporary/${id}`;
        const fileName = safeFileName(file.name);
        const expiresAt = new Date(Date.now() + expiryHours * 60 * 60 * 1000).toISOString();
        try {
          await env.FILES.put(objectKey, await file.arrayBuffer(), {
            httpMetadata: { contentType: file.type },
            customMetadata: { ownerId, fileId: id, storageType: "temporary" },
          });
          await env.DB.prepare(
            "INSERT INTO vault_files (id, owner_id, file_name, display_name, category, storage_type, r2_object_key, mime_type, size_bytes, expires_at) VALUES (?, ?, ?, ?, 'Temporary', 'temporary', ?, ?, ?, ?)",
          ).bind(id, ownerId, fileName, fileName, objectKey, file.type, file.size, expiresAt).run();
          await recordAudit(env, ownerId, "temporary_file.uploaded", id);
          return Response.json({ok:true,file:{id,file_name:fileName,mime_type:file.type,size_bytes:file.size,expires_at:expiresAt}}, {status:201});
        } catch {
          await env.FILES.delete(objectKey).catch(() => undefined);
          return jsonError("Temporary upload could not be saved", 500);
        }
      }

      if (url.pathname === "/api/vault/files" && request.method === "GET") {
        try {
          const result = await env.DB.prepare(
            "SELECT id, file_name, display_name, category, mime_type, size_bytes, created_at FROM vault_files WHERE owner_id = ? AND status = 'active' AND storage_type = 'permanent' ORDER BY created_at DESC LIMIT 200",
          ).bind(ownerId).all();
          return Response.json({ files: result.results ?? [] });
        } catch {
          return jsonError("Unable to list files", 500);
        }
      }

      if (url.pathname === "/api/vault/files" && request.method === "POST") {
        const contentLength = Number(request.headers.get("content-length") ?? "0");
        if (contentLength > MAX_FILE_SIZE + 128 * 1024) return jsonError("File exceeds the 10 MB limit", 413);
        let form: FormData;
        try {
          form = await request.formData();
        } catch {
          return jsonError("Expected a multipart file upload", 400);
        }
        const file = form.get("file");
        if (!(file instanceof File) || file.size < 1) return jsonError("Choose a non-empty file", 400);
        if (file.size > MAX_FILE_SIZE) return jsonError("File exceeds the 10 MB limit", 413);
        if (!ALLOWED_TYPES.has(file.type)) return jsonError("Only PDF, JPG, PNG and TXT files are allowed", 415);

        const id = crypto.randomUUID();
        const objectKey = `owners/${ownerId}/${id}`;
        const fileName = safeFileName(file.name);
        try {
          await env.FILES.put(objectKey, await file.arrayBuffer(), {
            httpMetadata: { contentType: file.type },
            customMetadata: { ownerId, fileId: id },
          });
          await env.DB.prepare(
            "INSERT INTO vault_files (id, owner_id, file_name, display_name, category, storage_type, r2_object_key, mime_type, size_bytes) VALUES (?, ?, ?, ?, ?, 'permanent', ?, ?, ?)",
          ).bind(id, ownerId, fileName, fileName, "Personal", objectKey, file.type, file.size).run();
          await recordAudit(env, ownerId, "file.uploaded", id);
          return Response.json({ ok: true, file: { id, file_name: fileName, mime_type: file.type, size_bytes: file.size } }, { status: 201 });
        } catch {
          await env.FILES.delete(objectKey).catch(() => undefined);
          return jsonError("Upload could not be saved. Please try again.", 500);
        }
      }

      const fileActionMatch = url.pathname.match(/^\/api\/vault\/files\/([0-9a-f-]+)$/i);
      if (fileActionMatch && request.method === "PATCH") {
        let body: { fileName?: unknown; category?: unknown };
        try { body = await request.json() as { fileName?: unknown; category?: unknown }; }
        catch { return jsonError("Invalid JSON body", 400); }
        const allowedCategories = new Set(["Personal", "Identity", "Education", "Employment", "Finance", "Medical", "Other"]);
        if (body.fileName === undefined && body.category === undefined) return jsonError("No document changes were provided", 400);
        if (body.fileName !== undefined && (typeof body.fileName !== "string" || !body.fileName.trim() || body.fileName.length > 180)) return jsonError("Filename must contain 1–180 characters", 400);
        if (body.category !== undefined && (typeof body.category !== "string" || !allowedCategories.has(body.category))) return jsonError("Choose a valid document category", 400);
        const existing = await env.DB.prepare("SELECT id FROM vault_files WHERE id = ? AND owner_id = ? AND status = 'active' LIMIT 1").bind(fileActionMatch[1], ownerId).first<{ id: string }>();
        if (!existing) return jsonError("File not found", 404);
        try {
          if (body.fileName !== undefined) {
            const fileName = safeFileName(body.fileName.trim());
            await env.DB.prepare("UPDATE vault_files SET file_name = ?, display_name = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ? AND owner_id = ? AND status = 'active'").bind(fileName, fileName, fileActionMatch[1], ownerId).run();
            await recordAudit(env, ownerId, "file.renamed", fileActionMatch[1]);
          }
          if (body.category !== undefined) {
            await env.DB.prepare("UPDATE vault_files SET category = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ? AND owner_id = ? AND status = 'active'").bind(body.category, fileActionMatch[1], ownerId).run();
            await recordAudit(env, ownerId, "file.category_updated", fileActionMatch[1]);
          }
          const updated = await env.DB.prepare("SELECT id, file_name, category FROM vault_files WHERE id = ? AND owner_id = ?").bind(fileActionMatch[1], ownerId).first();
          return Response.json({ ok: true, file: updated });
        } catch { return jsonError("Unable to update document", 500); }
      }

      if (fileActionMatch && request.method === "DELETE") {
        const row = await env.DB.prepare("SELECT id, r2_object_key FROM vault_files WHERE id = ? AND owner_id = ? AND status = 'active' LIMIT 1").bind(fileActionMatch[1], ownerId).first<{ id: string; r2_object_key: string }>();
        if (!row) return jsonError("File not found", 404);
        try {
          await env.DB.prepare("UPDATE vault_files SET status = 'deleting', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ? AND owner_id = ?").bind(row.id, ownerId).run();
          await env.FILES.delete(row.r2_object_key);
          await env.DB.prepare("DELETE FROM vault_files WHERE id = ? AND owner_id = ? AND status = 'deleting'").bind(row.id, ownerId).run();
          await recordAudit(env, ownerId, "file.deleted", row.id);
          return Response.json({ ok: true });
        } catch { return jsonError("Delete did not complete. The file is marked for cleanup; retry or contact support.", 500); }
      }
      const previewMatch = url.pathname.match(/^\/api\/vault\/files\/([0-9a-f-]+)\/preview$/i);
      if (previewMatch && request.method === "GET") {
        const row = await env.DB.prepare(
          "SELECT id, file_name, r2_object_key, mime_type FROM vault_files WHERE id = ? AND owner_id = ? AND status = 'active' AND (storage_type = 'permanent' OR expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) LIMIT 1",
        ).bind(previewMatch[1], ownerId).first<{ id: string; file_name: string; r2_object_key: string; mime_type: string }>();
        if (!row) return jsonError("File not found", 404);
        if (!new Set(["application/pdf", "image/jpeg", "image/png", "text/plain"]).has(row.mime_type)) {
          return jsonError("Preview is not available for this file type", 415);
        }
        const object = await env.FILES.get(row.r2_object_key);
        if (!object) return jsonError("Stored file is unavailable", 404);
        const headers = new Headers({
          "content-type": row.mime_type,
          "content-disposition": "inline; filename*=UTF-8''" + encodeURIComponent(row.file_name),
          "cache-control": "private, no-store",
          "x-content-type-options": "nosniff",
          "content-security-policy": "default-src 'none'; sandbox",
        });
        return new Response(await object.arrayBuffer(), { headers });
      }

      const downloadMatch = url.pathname.match(/^\/api\/vault\/files\/([0-9a-f-]+)\/download$/i);
      if (downloadMatch && request.method === "GET") {
        const row = await env.DB.prepare(
          "SELECT id, file_name, r2_object_key, mime_type FROM vault_files WHERE id = ? AND owner_id = ? AND status = 'active' AND (storage_type = 'permanent' OR expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) LIMIT 1",
        ).bind(downloadMatch[1], ownerId).first<{ id: string; file_name: string; r2_object_key: string; mime_type: string }>();
        if (!row) return jsonError("File not found", 404);
        const object = await env.FILES.get(row.r2_object_key);
        if (!object) return jsonError("Stored file is unavailable", 404);
        const headers = new Headers({
          "content-type": row.mime_type,
          "content-disposition": "attachment; filename*=UTF-8''" + encodeURIComponent(row.file_name),
          "cache-control": "private, no-store",
          "x-content-type-options": "nosniff",
        });
        return new Response(await object.arrayBuffer(), { headers });
      }

      return jsonError("Vault endpoint not found", 404);
    }

    if (url.pathname.startsWith("/api/auth/")) {
      if (!env.BETTER_AUTH_SECRET || !env.BETTER_AUTH_URL) return jsonError("Authentication is not configured", 503);
      return createAuth(env).handler(request);
    }
    return new Response("Not found", { status: 404 });
  },
};
