import { betterAuth } from "better-auth";
import type { D1Database } from "@cloudflare/workers-types";

interface Env {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  OWNER_SETUP_SECRET: string;
}

function jsonError(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

// Compare setup secrets without returning early on the first differing character.
function constantTimeEqual(left: string, right: string): boolean {
  const length = Math.max(left.length, right.length);
  let difference = left.length ^ right.length;

  for (let index = 0; index < length; index += 1) {
    difference |= (left.charCodeAt(index) || 0) ^ (right.charCodeAt(index) || 0);
  }

  return difference === 0;
}

function createAuth(env: Env) {
  return betterAuth({
    database: env.DB,
    secret: env.BETTER_AUTH_SECRET,
    baseURL: env.BETTER_AUTH_URL,
    trustedOrigins: [env.BETTER_AUTH_URL],
    emailAndPassword: {
      enabled: true,
      // Public sign-up is blocked by the Worker. The first owner is created
      // only through the one-time, secret-protected setup endpoint below.
      disableSignUp: false,
      minPasswordLength: 12,
      maxPasswordLength: 128,
    },
    advanced: {
      useSecureCookies: true,
      ipAddress: {
        ipAddressHeaders: ["cf-connecting-ip"],
      },
    },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      try {
        await env.DB.prepare("SELECT 1").first();
        return Response.json({
          ok: true,
          service: "tholsvault-api",
          status: "authentication-foundation",
          database: "connected",
        });
      } catch {
        return jsonError("Database unavailable", 503);
      }
    }

    if (url.pathname === "/api/auth/sign-up/email") {
      return jsonError("Public registration is disabled", 404);
    }

    if (url.pathname === "/api/owner/setup") {
      if (request.method !== "POST") {
        return jsonError("Method not allowed", 405);
      }

      if (!env.OWNER_SETUP_SECRET || !env.BETTER_AUTH_SECRET || !env.BETTER_AUTH_URL) {
        return jsonError("Owner setup is not configured", 503);
      }

      const suppliedSecret = request.headers.get("x-owner-setup-secret") ?? "";
      if (!constantTimeEqual(suppliedSecret, env.OWNER_SETUP_SECRET)) {
        return jsonError("Invalid setup credentials", 401);
      }

      const contentLength = Number(request.headers.get("content-length") ?? "0");
      if (contentLength > 8_192) {
        return jsonError("Request too large", 413);
      }

      let body: { name?: unknown; email?: unknown; password?: unknown };
      try {
        body = await request.json();
      } catch {
        return jsonError("Invalid JSON body", 400);
      }

      if (
        typeof body.name !== "string" ||
        typeof body.email !== "string" ||
        typeof body.password !== "string" ||
        body.name.trim().length < 1 ||
        body.name.length > 100 ||
        body.email.length > 254 ||
        body.password.length < 12 ||
        body.password.length > 128
      ) {
        return jsonError("Provide a valid name, email and a password of 12–128 characters", 400);
      }

      try {
        const existing = await env.DB.prepare("SELECT id FROM user LIMIT 1").first<{ id: string }>();
        if (existing) {
          return jsonError("Owner account has already been created", 409);
        }

        // The primary key makes simultaneous setup attempts mutually exclusive.
        const lock = await env.DB
          .prepare("INSERT OR IGNORE INTO owner_setup_lock (id) VALUES ('owner')")
          .run();

        if (lock.meta.changes !== 1) {
          return jsonError("Owner setup has already been claimed", 409);
        }

        const auth = createAuth(env);
        const response = await auth.api.signUpEmail({
          body: {
            name: body.name.trim(),
            email: body.email.trim().toLowerCase(),
            password: body.password,
          },
          headers: request.headers,
          asResponse: true,
        });

        if (!response.ok) {
          const user = await env.DB.prepare("SELECT id FROM user LIMIT 1").first<{ id: string }>();
          if (!user) {
            await env.DB.prepare("DELETE FROM owner_setup_lock WHERE id = 'owner'").run();
          }
        }

        return response;
      } catch {
        // Keep the lock if an owner was created; otherwise allow a safe retry.
        const user = await env.DB.prepare("SELECT id FROM user LIMIT 1").first<{ id: string }>();
        if (!user) {
          await env.DB.prepare("DELETE FROM owner_setup_lock WHERE id = 'owner'").run();
        }
        return jsonError("Owner setup failed. Check the deployment logs and try again.", 500);
      }
    }

    if (url.pathname.startsWith("/api/vault/")) {
      if (!env.BETTER_AUTH_SECRET || !env.BETTER_AUTH_URL) {
        return jsonError("Authentication is not configured", 503);
      }

      const auth = createAuth(env);
      const session = await auth.api.getSession({ headers: request.headers });

      if (!session?.user) {
        return jsonError("Authentication required", 401);
      }

      if (url.pathname === "/api/vault/me" && request.method === "GET") {
        return Response.json({
          user: {
            id: session.user.id,
            name: session.user.name,
            email: session.user.email,
          },
          access: "owner",
        });
      }

      return jsonError("Vault endpoint not found", 404);
    }

        if (url.pathname.startsWith("/api/auth/")) {
      if (!env.BETTER_AUTH_SECRET || !env.BETTER_AUTH_URL) {
        return jsonError("Authentication is not configured", 503);
      }
      return createAuth(env).handler(request);
    }

    return new Response("Not found", { status: 404 });
  },
};
