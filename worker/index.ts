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


function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
async function hashSharePassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 210000 }, material, 256);
  const hex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `pbkdf2${hex(salt)}${hex(new Uint8Array(bits))}`;
}
async function verifySharePassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  let saltHex: string;
  let expected: string;
  if (parts.length === 3 && parts[0] === "pbkdf2") {
    [, saltHex, expected] = parts;
  } else if (parts.length === 1 && stored.startsWith("pbkdf2") && stored.length === 5 + 32 + 64) {
    // Backward compatibility for links created before the separator-format fix.
    saltHex = stored.slice(5, 37);
    expected = stored.slice(37);
  } else {
    return false;
  }
  if (!/^[a-f0-9]{32}$/i.test(saltHex) || !/^[a-f0-9]{64}$/i.test(expected)) return false;
  const salt = new Uint8Array(saltHex.match(/.{2}/g)?.map((part) => parseInt(part, 16)) ?? []);
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 210000 }, material, 256);
  const actual = Array.from(new Uint8Array(bits), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return constantTimeEqual(actual, expected);
}


function isBase64Url(value: unknown, minLength: number, maxLength: number): value is string {
  return typeof value === "string" && value.length >= minLength && value.length <= maxLength && /^[A-Za-z0-9_-]+$/.test(value);
}

function validateVaultEnvelopes(passphrase: unknown, recovery: unknown): boolean {
  if (!passphrase || typeof passphrase !== "object" || !recovery || typeof recovery !== "object") return false;
  const p = passphrase as Record<string, unknown>;
  const r = recovery as Record<string, unknown>;
  return p.version === 1 && p.algorithm === "AES-256-GCM" &&
    p.kdf === "PBKDF2-SHA-256" && p.iterations === 600000 &&
    isBase64Url(p.salt, 22, 22) && isBase64Url(p.iv, 16, 16) &&
    isBase64Url(p.ciphertext, 64, 256) &&
    r.version === 1 && r.algorithm === "AES-256-GCM" &&
    isBase64Url(r.iv, 16, 16) && isBase64Url(r.ciphertext, 64, 256);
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


    // Public shares expose ciphertext only. The decryption secret is never sent
    // to this Worker: it lives in the URL fragment and is read by recipient JavaScript.
    const publicShareMatch = url.pathname.match(/^\/api\/share\/([a-f0-9]{64})(?:\/(view|download))?$/i);
    if (publicShareMatch) {
      const tokenHash = await sha256Hex(publicShareMatch[1]);
      if (!publicShareMatch[2] && request.method === "GET") {
        const share = await env.DB.prepare(
          "SELECT s.file_id, s.allow_view, s.allow_download, s.max_access_count, s.access_count, s.expires_at, s.revoked_at, s.share_key_iv, s.share_wrapped_file_key, f.file_name, f.mime_type, f.size_bytes, f.encryption_iv FROM file_shares s JOIN vault_files f ON f.id = s.file_id WHERE s.token_hash = ? AND f.status = 'active' AND f.storage_type = 'permanent' LIMIT 1"
        ).bind(tokenHash).first<{file_id:string;allow_view:number;allow_download:number;max_access_count:number|null;access_count:number;expires_at:string;revoked_at:string|null;share_key_iv:string|null;share_wrapped_file_key:string|null;file_name:string;mime_type:string;size_bytes:number;encryption_iv:string|null}>();
        if (!share || share.revoked_at || Date.parse(share.expires_at) <= Date.now() ||
            (share.max_access_count !== null && share.access_count >= share.max_access_count) ||
            !share.share_key_iv || !share.share_wrapped_file_key || !share.encryption_iv) return jsonError("This share link is unavailable, expired, or revoked.", 404);
        return Response.json({
          file: { id: share.file_id, file_name: share.file_name, mime_type: share.mime_type, size_bytes: share.size_bytes },
          allowView: share.allow_view === 1,
          allowDownload: share.allow_download === 1,
          expiresAt: share.expires_at,
          shareKeyEnvelope: { version: 1, algorithm: "AES-256-GCM", iv: share.share_key_iv, wrappedFileKey: share.share_wrapped_file_key },
          fileIv: share.encryption_iv,
        }, { headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" } });
      }
      if (publicShareMatch[2] && request.method === "POST") {
        const action = publicShareMatch[2];
        const permission = action === "view" ? "allow_view" : "allow_download";
        const increment = await env.DB.prepare(
          `UPDATE file_shares SET access_count = access_count + 1 WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now') AND ${permission} = 1 AND (max_access_count IS NULL OR access_count < max_access_count)`
        ).bind(tokenHash).run();
        if (increment.meta.changes !== 1) return jsonError("This link has expired, reached its access limit, or does not allow this action.", 403);
        const share = await env.DB.prepare(
          "SELECT s.file_id, s.share_key_iv, s.share_wrapped_file_key, f.r2_object_key, f.mime_type, f.encryption_iv FROM file_shares s JOIN vault_files f ON f.id = s.file_id WHERE s.token_hash = ? AND s.revoked_at IS NULL AND f.status = 'active' LIMIT 1"
        ).bind(tokenHash).first<{file_id:string;share_key_iv:string|null;share_wrapped_file_key:string|null;r2_object_key:string;mime_type:string;encryption_iv:string|null}>();
        if (!share || !share.share_key_iv || !share.share_wrapped_file_key || !share.encryption_iv) return jsonError("Shared document is unavailable.", 404);
        const object = await env.FILES.get(share.r2_object_key);
        if (!object) return jsonError("Shared document is unavailable.", 404);
        return new Response(await object.arrayBuffer(), {
          headers: {
            "content-type": "application/octet-stream",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "x-share-file-id": share.file_id,
            "x-share-file-iv": share.encryption_iv,
            "x-share-key-iv": share.share_key_iv,
            "x-share-wrapped-file-key": share.share_wrapped_file_key,
            "x-share-mime-type": share.mime_type,
          },
        });
      }
      return jsonError("Method not allowed", 405);
    }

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

      if (url.pathname === "/api/vault/storage-status" && request.method === "GET") {
        try {
          const [fileRows, shareRows, auditRows, envelopeRows] = await Promise.all([
            env.DB.prepare("SELECT COUNT(*) AS total, COALESCE(SUM(length(CAST(COALESCE(id,'') || COALESCE(file_name,'') || COALESCE(display_name,'') || COALESCE(category,'') || COALESCE(r2_object_key,'') || COALESCE(mime_type,'') || COALESCE(encryption_version,'') || COALESCE(encryption_metadata,'') || COALESCE(created_at,'') AS BLOB))), 0) AS bytes FROM vault_files WHERE owner_id = ?").bind(ownerId).first<{total:number;bytes:number}>(),
            env.DB.prepare("SELECT COUNT(*) AS total, COALESCE(SUM(length(CAST(COALESCE(id,'') || COALESCE(token_hash,'') || COALESCE(password_hash,'') || COALESCE(share_key_iv,'') || COALESCE(share_wrapped_file_key,'') || COALESCE(created_at,'') AS BLOB))), 0) AS bytes FROM file_shares WHERE owner_id = ?").bind(ownerId).first<{total:number;bytes:number}>(),
            env.DB.prepare("SELECT COUNT(*) AS total, COALESCE(SUM(length(CAST(id || event_type || resource_type || resource_id || created_at AS BLOB))), 0) AS bytes FROM audit_events WHERE owner_id = ?").bind(ownerId).first<{total:number;bytes:number}>(),
            env.DB.prepare("SELECT COUNT(*) AS total, COALESCE(SUM(length(CAST(owner_id || passphrase_envelope || recovery_envelope AS BLOB))), 0) AS bytes FROM vault_key_envelopes WHERE owner_id = ?").bind(ownerId).first<{total:number;bytes:number}>(),
          ]);
          let objectBytes = 0;
          let objectCount = 0;
          let cursor: string | undefined;
          do {
            const page = await env.FILES.list({ prefix: ownerId + "/", limit: 1000, cursor });
            for (const object of page.objects) {
              objectBytes += object.size;
              objectCount += 1;
            }
            cursor = page.truncated ? page.cursor : undefined;
          } while (cursor);
          const d1EstimatedBytes = (fileRows?.bytes ?? 0) + (shareRows?.bytes ?? 0) + (auditRows?.bytes ?? 0) + (envelopeRows?.bytes ?? 0);
          return Response.json({
            connected: { d1: true, r2: true },
            d1: { estimatedBytes: d1EstimatedBytes, files: fileRows?.total ?? 0, shares: shareRows?.total ?? 0, auditEvents: auditRows?.total ?? 0 },
            r2: { bytes: objectBytes, objects: objectCount },
            measuredAt: new Date().toISOString(),
          }, { headers: { "cache-control": "private, no-store" } });
        } catch {
          return jsonError("Unable to read storage status. Check D1 and R2 bindings.", 503);
        }
      }

      if (url.pathname === "/api/vault/overview" && request.method === "GET") {
        try {
          const [permanent, temporary, shared, recent] = await Promise.all([
            env.DB.prepare("SELECT COUNT(*) AS total FROM vault_files WHERE owner_id = ? AND storage_type = 'permanent' AND status = 'active'").bind(ownerId).first<{total:number}>(),
            env.DB.prepare("SELECT COUNT(*) AS total FROM vault_files WHERE owner_id = ? AND storage_type = 'temporary' AND status = 'active' AND expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')").bind(ownerId).first<{total:number}>(),
            env.DB.prepare("SELECT COUNT(*) AS total FROM file_shares WHERE owner_id = ? AND revoked_at IS NULL AND expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')").bind(ownerId).first<{total:number}>(),
            env.DB.prepare("SELECT id, file_name, category, mime_type, size_bytes, created_at FROM vault_files WHERE owner_id = ? AND storage_type = 'permanent' AND status = 'active' ORDER BY created_at DESC LIMIT 5").bind(ownerId).all(),
          ]);
          return Response.json({
            counts: { permanent: permanent?.total ?? 0, temporary: temporary?.total ?? 0, shared: shared?.total ?? 0 },
            recent: recent.results ?? [],
          }, { headers: { "cache-control": "private, no-store" } });
        } catch {
          return jsonError("Unable to load overview statistics.", 500);
        }
      }



      // Vault key setup stores only encrypted envelopes generated in the browser.
      if (url.pathname === "/api/vault/key-status" && request.method === "GET") {
        try {
          const row = await env.DB.prepare(
            "SELECT envelope_version, created_at FROM vault_key_envelopes WHERE owner_id = ? LIMIT 1",
          ).bind(ownerId).first<{ envelope_version: number; created_at: string }>();
          return Response.json({ initialized: !!row, version: row?.envelope_version ?? null, createdAt: row?.created_at ?? null });
        } catch {
          return jsonError("Vault key storage is not ready. Apply the latest database migration.", 503);
        }
      }

      if (url.pathname === "/api/vault/key-envelope" && request.method === "GET") {
        try {
          const row = await env.DB.prepare(
            "SELECT passphrase_envelope, recovery_envelope, envelope_version FROM vault_key_envelopes WHERE owner_id = ? LIMIT 1",
          ).bind(ownerId).first<{ passphrase_envelope: string; recovery_envelope: string; envelope_version: number }>();
          if (!row) return jsonError("Vault security has not been initialized.", 404);
          return Response.json({
            version: row.envelope_version,
            passphraseEnvelope: JSON.parse(row.passphrase_envelope),
            recoveryEnvelope: JSON.parse(row.recovery_envelope),
          });
        } catch {
          return jsonError("Unable to load encrypted vault key envelopes.", 503);
        }
      }

      if (url.pathname === "/api/vault/key-setup" && request.method === "POST") {
        const contentLength = Number(request.headers.get("content-length") ?? "0");
        if (contentLength > 8_192) return jsonError("Request too large", 413);
        let body: { passphraseEnvelope?: unknown; recoveryEnvelope?: unknown };
        try { body = await request.json() as typeof body; }
        catch { return jsonError("Invalid JSON body", 400); }
        if (!validateVaultEnvelopes(body.passphraseEnvelope, body.recoveryEnvelope)) {
          return jsonError("Invalid or unsupported encrypted key envelopes.", 400);
        }
        try {
          const existing = await env.DB.prepare(
            "SELECT owner_id FROM vault_key_envelopes WHERE owner_id = ? LIMIT 1",
          ).bind(ownerId).first<{ owner_id: string }>();
          if (existing) return jsonError("Vault security has already been initialized. Key replacement is not available yet.", 409);
          const result = await env.DB.prepare(
            "INSERT OR IGNORE INTO vault_key_envelopes (owner_id, passphrase_envelope, recovery_envelope, envelope_version) VALUES (?, ?, ?, 1)",
          ).bind(ownerId, JSON.stringify(body.passphraseEnvelope), JSON.stringify(body.recoveryEnvelope)).run();
          if (result.meta.changes !== 1) return jsonError("Vault security was initialized in another request. Refresh and check its status.", 409);
          return Response.json({ ok: true, initialized: true, version: 1 }, { status: 201 });
        } catch {
          return jsonError("Unable to save vault key envelopes. Apply the latest database migration and retry.", 503);
        }
      }

      if (url.pathname === "/api/vault/shares" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT s.id, s.file_id, f.file_name, s.allow_view, s.allow_download, s.max_access_count, s.access_count, s.expires_at, s.revoked_at, s.created_at, CASE WHEN s.password_hash IS NULL THEN 0 ELSE 1 END AS password_protected FROM file_shares s JOIN vault_files f ON f.id = s.file_id WHERE s.owner_id = ? ORDER BY s.created_at DESC LIMIT 200",
        ).bind(ownerId).all();
        return Response.json({shares:result.results ?? []});
      }
      if (url.pathname === "/api/vault/shares" && request.method === "POST") {
        let body: {fileId?:unknown;expiresHours?:unknown;allowView?:unknown;allowDownload?:unknown;maxAccessCount?:unknown;shareKeyIv?:unknown;shareWrappedFileKey?:unknown};
        try { body = await request.json() as typeof body; } catch { return jsonError("Invalid JSON body",400); }
        if (typeof body.fileId !== "string" || !/^[0-9a-f-]{36}$/i.test(body.fileId)) return jsonError("Choose a valid document.",400);
        const expiresHours = Number(body.expiresHours);
        if (![1,24,72,168,720].includes(expiresHours)) return jsonError("Choose a valid link expiry.",400);
        const allowView = body.allowView !== false;
        const allowDownload = body.allowDownload === true;
        if (!allowView && !allowDownload) return jsonError("Allow viewing or downloading.",400);
        const maxAccessCount = body.maxAccessCount === null || body.maxAccessCount === undefined || body.maxAccessCount === "" ? null : Number(body.maxAccessCount);
        if (maxAccessCount !== null && (!Number.isInteger(maxAccessCount) || maxAccessCount < 1 || maxAccessCount > 10000)) return jsonError("Access limit must be between 1 and 10,000.",400);
        if (!isBase64Url(body.shareKeyIv,16,16) || !isBase64Url(body.shareWrappedFileKey,64,64)) return jsonError("Recipient key envelope is invalid.",400);
        const file = await env.DB.prepare("SELECT id, storage_type, encryption_version, encryption_iv, encryption_metadata FROM vault_files WHERE id = ? AND owner_id = ? AND status = 'active' AND storage_type = 'permanent' LIMIT 1").bind(body.fileId,ownerId).first<{id:string;storage_type:string;encryption_version:string|null;encryption_iv:string|null;encryption_metadata:string|null}>();
        if (!file) return jsonError("Document not found.",404);
        if (file.encryption_version !== "2" || !file.encryption_iv || !file.encryption_metadata) return jsonError("Only version 2 encrypted documents can be shared.",423);
        let metadata: {version:number;algorithm:string};
        try { metadata = JSON.parse(file.encryption_metadata); } catch { return jsonError("Document encryption metadata is invalid.",423); }
        if (metadata.version !== 2 || metadata.algorithm !== "AES-256-GCM") return jsonError("Document encryption metadata is unsupported.",423);
        const token = randomToken();
        const tokenHash = await sha256Hex(token);
        const expiresAt = new Date(Date.now() + expiresHours * 3600000).toISOString();
        const id = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO file_shares (id,file_id,owner_id,token_hash,share_key_iv,share_wrapped_file_key,allow_view,allow_download,max_access_count,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(id,file.id,ownerId,tokenHash,body.shareKeyIv,body.shareWrappedFileKey,allowView?1:0,allowDownload?1:0,maxAccessCount,expiresAt).run();
        await recordAudit(env,ownerId,"share.created",file.id);
        return Response.json({ok:true,share:{id,token,url: `${env.BETTER_AUTH_URL.replace(/\/$/,"")}/share/${token}`,expires_at:expiresAt}}, {status:201});
      }
      const revokeShareMatch = url.pathname.match(/^\/api\/vault\/shares\/([0-9a-f-]+)\/revoke$/i);
      if (revokeShareMatch && request.method === "POST") {
        const result = await env.DB.prepare("UPDATE file_shares SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ? AND owner_id = ? AND revoked_at IS NULL").bind(revokeShareMatch[1],ownerId).run();
        if (result.meta.changes !== 1) return jsonError("Share link not found or already revoked.",404);
        await recordAudit(env,ownerId,"share.revoked",revokeShareMatch[1]);
        return Response.json({ok:true});
      }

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
        let form: FormData;
        try { form = await request.formData(); } catch { return jsonError("Invalid temporary upload form.", 400); }
        const file = form.get("file");
        const expiryHours = Number(form.get("expiryHours"));
        if (!(file instanceof File)) return jsonError("Choose a file to upload.", 400);
        if (![1, 24, 72, 168, 720].includes(expiryHours)) return jsonError("Choose a valid expiry period.", 400);
        if (!ALLOWED_TYPES.has(file.type)) return jsonError("Unsupported file type.", 415);
        if (file.size < 1 || file.size > MAX_FILE_SIZE) return jsonError("File size must be between 1 byte and 10 MB.", 413);
        const fileId = crypto.randomUUID();
        const safeName = safeFileName(file.name);
        const objectKey = ownerId + "/temporary/" + fileId;
        const expiresAt = new Date(Date.now() + expiryHours * 3600000).toISOString();
        try {
          await env.FILES.put(objectKey, await file.arrayBuffer(), {
            httpMetadata: { contentType: file.type },
            customMetadata: { fileId, storageType: "temporary" },
          });
          await env.DB.prepare(
            "INSERT INTO vault_files (id, owner_id, file_name, display_name, category, storage_type, status, r2_object_key, mime_type, size_bytes, expires_at) VALUES (?, ?, ?, ?, 'Temporary', 'temporary', 'active', ?, ?, ?, ?)"
          ).bind(fileId, ownerId, safeName, safeName, objectKey, file.type, file.size, expiresAt).run();
          await recordAudit(env, ownerId, "temporary_file.uploaded", fileId);
          return Response.json({ ok: true, file: { id: fileId, file_name: safeName, mime_type: file.type, size_bytes: file.size, expires_at: expiresAt } }, { status: 201 });
        } catch {
          await env.FILES.delete(objectKey).catch(() => undefined);
          return jsonError("Temporary upload could not be saved. Please retry.", 500);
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
        let form: FormData;
        try { form = await request.formData(); } catch { return jsonError("Invalid encrypted upload form.", 400); }
        const file = form.get("file");
        const fileId = form.get("fileId");
        const fileNameValue = form.get("fileName");
        const mimeType = form.get("mimeType");
        const originalSizeValue = form.get("originalSize");
        const iv = form.get("iv");
        const encryptionMetadataValue = form.get("encryptionMetadata");
        const originalSize = Number(originalSizeValue);
        if (!(file instanceof File) || typeof fileId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(fileId)) return jsonError("Invalid encrypted file or file ID.", 400);
        if (typeof fileNameValue !== "string" || !fileNameValue.trim() || fileNameValue.length > 180) return jsonError("Invalid file name.", 400);
        if (typeof mimeType !== "string" || !ALLOWED_TYPES.has(mimeType)) return jsonError("Unsupported file type.", 415);
        if (!Number.isSafeInteger(originalSize) || originalSize < 1 || originalSize > MAX_FILE_SIZE) return jsonError("File size must be between 1 byte and 10 MB.", 413);
        if (!isBase64Url(iv, 16, 16) || file.size !== originalSize + 16 || typeof encryptionMetadataValue !== "string" || encryptionMetadataValue.length > 2048) return jsonError("Encrypted file metadata is invalid.", 400);
        let encryptionMetadata: {version:2;algorithm:"AES-256-GCM";keyIv:string;wrappedKey:string};
        try {
          encryptionMetadata = JSON.parse(encryptionMetadataValue);
        } catch {
          return jsonError("Per-document encryption metadata is invalid.", 400);
        }
        if (!encryptionMetadata || encryptionMetadata.version !== 2 || encryptionMetadata.algorithm !== "AES-256-GCM" ||
            !isBase64Url(encryptionMetadata.keyIv, 16, 16) || !isBase64Url(encryptionMetadata.wrappedKey, 64, 64)) {
          return jsonError("Per-document encryption metadata is invalid.", 400);
        }
        const keyEnvelope = await env.DB.prepare("SELECT owner_id FROM vault_key_envelopes WHERE owner_id = ? LIMIT 1").bind(ownerId).first<{owner_id:string}>();
        if (!keyEnvelope) return jsonError("Initialize vault security before uploading.", 409);
        const existing = await env.DB.prepare("SELECT id FROM vault_files WHERE id = ? LIMIT 1").bind(fileId).first<{id:string}>();
        if (existing) return jsonError("File ID already exists. Retry the upload.", 409);
        const safeName = safeFileName(fileNameValue);
        const objectKey = ownerId + "/" + fileId;
        try {
          await env.FILES.put(objectKey, await file.arrayBuffer(), {
            httpMetadata: { contentType: "application/octet-stream" },
            customMetadata: { encryptionVersion: "2", fileId },
          });
          await env.DB.prepare(
            "INSERT INTO vault_files (id, owner_id, file_name, display_name, category, storage_type, status, r2_object_key, mime_type, size_bytes, encryption_version, encryption_iv, encryption_metadata) VALUES (?, ?, ?, ?, 'Personal', 'permanent', 'active', ?, ?, ?, '2', ?, ?)"
          ).bind(fileId, ownerId, safeName, safeName, objectKey, mimeType, originalSize, iv, JSON.stringify(encryptionMetadata)).run();
          await recordAudit(env, ownerId, "file.encrypted_uploaded", fileId);
          return Response.json({ ok: true, file: { id: fileId, file_name: safeName, mime_type: mimeType, size_bytes: originalSize } }, { status: 201 });
        } catch {
          await env.FILES.delete(objectKey).catch(() => undefined);
          return jsonError("Encrypted upload could not be saved. Please retry.", 500);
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
          "SELECT id, file_name, r2_object_key, mime_type, storage_type, encryption_version, encryption_iv, encryption_metadata FROM vault_files WHERE id = ? AND owner_id = ? AND status = 'active' AND (storage_type = 'permanent' OR expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) LIMIT 1",
        ).bind(previewMatch[1], ownerId).first<{ id: string; file_name: string; r2_object_key: string; mime_type: string; storage_type: string; encryption_version: string | null; encryption_iv: string | null; encryption_metadata: string | null }>();
        if (!row) return jsonError("File not found", 404);
        if (row.storage_type === "temporary") {
          const object = await env.FILES.get(row.r2_object_key);
          if (!object) return jsonError("Stored file is unavailable", 404);
          return new Response(await object.arrayBuffer(), { headers: {
            "content-type": row.mime_type, "content-disposition": "inline",
            "cache-control": "private, no-store", "x-content-type-options": "nosniff",
            "content-security-policy": "default-src 'none'; sandbox",
            "x-vault-storage-mode": "temporary-plaintext",
          }});
        }
        if (!["1", "2"].includes(row.encryption_version ?? "") || !row.encryption_iv) return jsonError("This file is legacy plaintext and is blocked until encrypted migration is available.", 423);
        if (row.encryption_version === "2" && !row.encryption_metadata) return jsonError("Per-document encryption metadata is missing.", 423);
        if (!new Set(["application/pdf", "image/jpeg", "image/png", "text/plain"]).has(row.mime_type)) {
          return jsonError("Preview is not available for this file type", 415);
        }
        const object = await env.FILES.get(row.r2_object_key);
        if (!object) return jsonError("Stored file is unavailable", 404);
        const headers = new Headers({
          "content-type": "application/octet-stream",
          "content-disposition": "attachment; filename=\"encrypted.bin\"",
          "cache-control": "private, no-store",
          "x-content-type-options": "nosniff",
          "content-security-policy": "default-src 'none'; sandbox",
          "x-vault-file-id": row.id,
          "x-vault-iv": row.encryption_iv,
          "x-vault-encryption-version": row.encryption_version ?? "1",
          ...(row.encryption_version === "2" && row.encryption_metadata ? { "x-vault-encryption-metadata": row.encryption_metadata } : {}),
        });
        return new Response(await object.arrayBuffer(), { headers });
      }

      const downloadMatch = url.pathname.match(/^\/api\/vault\/files\/([0-9a-f-]+)\/download$/i);
      if (downloadMatch && request.method === "GET") {
        const row = await env.DB.prepare(
          "SELECT id, file_name, r2_object_key, mime_type, storage_type, encryption_version, encryption_iv, encryption_metadata FROM vault_files WHERE id = ? AND owner_id = ? AND status = 'active' AND (storage_type = 'permanent' OR expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) LIMIT 1",
        ).bind(downloadMatch[1], ownerId).first<{ id: string; file_name: string; r2_object_key: string; mime_type: string; storage_type: string; encryption_version: string | null; encryption_iv: string | null; encryption_metadata: string | null }>();
        if (!row) return jsonError("File not found", 404);
        if (row.storage_type === "temporary") {
          const object = await env.FILES.get(row.r2_object_key);
          if (!object) return jsonError("Stored file is unavailable", 404);
          return new Response(await object.arrayBuffer(), { headers: {
            "content-type": "application/octet-stream",
            "content-disposition": `attachment; filename="${encodeURIComponent(row.file_name)}"`,
            "cache-control": "private, no-store", "x-content-type-options": "nosniff",
            "x-vault-storage-mode": "temporary-plaintext",
          }});
        }
        if (!["1", "2"].includes(row.encryption_version ?? "") || !row.encryption_iv) return jsonError("This file is legacy plaintext and is blocked until encrypted migration is available.", 423);
        if (row.encryption_version === "2" && !row.encryption_metadata) return jsonError("Per-document encryption metadata is missing.", 423);
        const object = await env.FILES.get(row.r2_object_key);
        if (!object) return jsonError("Stored file is unavailable", 404);
        const headers = new Headers({
          "content-type": "application/octet-stream",
          "content-disposition": "attachment; filename=\"encrypted.bin\"",
          "cache-control": "private, no-store",
          "x-content-type-options": "nosniff",
          "x-vault-file-id": row.id,
          "x-vault-iv": row.encryption_iv,
          "x-vault-encryption-version": row.encryption_version ?? "1",
          ...(row.encryption_version === "2" && row.encryption_metadata ? { "x-vault-encryption-metadata": row.encryption_metadata } : {}),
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
