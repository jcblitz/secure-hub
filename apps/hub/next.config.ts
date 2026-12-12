import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  transpilePackages: ["@secure-hub/contracts"],
  serverExternalPackages: ["pg"],
  agentRules: false,
  experimental: {
    agentUpgrade: false,
    serverActions: {
      bodySizeLimit: "10mb",
    },
  },
};

export default nextConfig;
