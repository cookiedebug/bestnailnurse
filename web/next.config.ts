import type { NextConfig } from "next";

// When API_PROXY_TARGET is set (for example on Railway, where the website and the
// API run as separate services), the website forwards /api/* to the backend.
// The browser then talks to a single address, so the login cookie is
// first-party and is sent back on every request. Leave API_PROXY_TARGET unset on
// Vercel: vercel.json already routes /api to the backend there.
const backendUrl = process.env.API_PROXY_TARGET?.trim().replace(/\/+$/, "");

const nextConfig: NextConfig = {
  distDir: process.env.NEXT_DIST_DIR ?? ".next",
  cacheComponents: true,
  partialPrefetching: true,
  async rewrites() {
    if (!backendUrl) return [];
    return [
      {
        source: "/api/:path*",
        destination: `${backendUrl}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
