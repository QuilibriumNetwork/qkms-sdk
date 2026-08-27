import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  // The SDK packages live in this workspace. Published consumers do not
  // need filesystem aliases: package conditions select browser-safe ESM.
  transpilePackages: [
    '@quilibrium/qkms-sdk-core',
    '@quilibrium/qkms-sdk-react',
  ],
};

export default nextConfig;
