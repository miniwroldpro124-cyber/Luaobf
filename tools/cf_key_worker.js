/**
 * Steph HUB - Optional Remote 32-Bit Key Shard Worker (Cloudflare Workers, Free Tier)
 * ====================================================================================
 * Deploy:
 *   1. Create a Cloudflare Worker and paste this script.
 *   2. Set Worker Secrets / Env Vars:
 *        KEY_SHARD = "0xA1B2C3D4"   (same 32-bit hex/decimal shard passed to `--remote-key-shard`)
 *        HUB_TOKEN = "your-secret"  (optional query param `?t=your-secret` appended to `--remote-key-url`)
 *   3. Build monolith with:
 *        python tools/prometheus_vm_obf.py --remote-key-url "https://<worker>.workers.dev/k?t=your-secret" --remote-key-shard 0xA1B2C3D4
 *
 * Security:
 *   Without the live 32-bit shard returned by this endpoint, the static GitHub file cannot
 *   reconstruct the F_67108859 x F_67108837 game-bound key offline even with GameId + DOM data.
 */
export default {
  async fetch(request, env) {
    if (request.method !== "GET") {
      return new Response("0", { status: 405, headers: { "Content-Type": "text/plain" } });
    }

    const url = new URL(request.url);
    const expectedToken = env.HUB_TOKEN || "";
    if (expectedToken && url.searchParams.get("t") !== expectedToken) {
      // Fail closed with a realistic decoy 32-bit integer so probing reveals nothing.
      return new Response("0x19F3A7C1", {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    const shard = (env.KEY_SHARD || "0").trim();
    return new Response(shard, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  },
};
