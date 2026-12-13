interface D1Binding {
  prepare(query: string): {
    first<T = unknown>(): Promise<T | null>;
  };
}

interface Env {
  DB: D1Binding;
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
          status: "foundation",
          database: "connected",
        });
      } catch {
        return Response.json(
          {
            ok: false,
            service: "tholsvault-api",
            status: "foundation",
            database: "unavailable",
          },
          { status: 503 },
        );
      }
    }

    return new Response("Not found", { status: 404 });
  },
};
