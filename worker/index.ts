import { handleApiRequest } from './router.ts';
import type { WorkerEnv } from './types.ts';

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname.startsWith('/api/')) {
      return handleApiRequest(request, env);
    }

    // Serve static React/Vite Worker Assets in Cloudflare Workers
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response('AetherRecon Worker API activo. Configura [assets] en wrangler.toml.', {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  },
};
