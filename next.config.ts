import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // A self-contained server in .next/standalone, for the Docker image.
  output: "standalone",
  experimental: {
    // forbidden() renders app/forbidden.tsx with HTTP 403 (invalid share links).
    authInterrupts: true,
  },
};

export default nextConfig;
