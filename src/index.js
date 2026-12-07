export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      try {
        await env.DB.prepare("SELECT 1").first();

        return Response.json({
          status: "ok",
          app: "CreatorPulse",
          database: "connected"
        });
      } catch (error) {
        return Response.json({
          status: "error",
          app: "CreatorPulse",
          database: "not connected"
        }, { status: 500 });
      }
    }

    return env.ASSETS.fetch(request);
  }
};
