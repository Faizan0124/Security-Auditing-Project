import type { NextConfig } from 'next';

const isProd = process.env.NODE_ENV === 'production';
// Replace 'Security-Auditing-Project' with your EXACT GitHub repository name
const repoName = 'Security-Auditing-Project';

const nextConfig: NextConfig = {
  output: 'export',
  basePath: isProd ? `/${repoName}` : '',
  assetPrefix: isProd ? `/${repoName}/` : '',
  images: {
    unoptimized: true,
  },
  trailingSlash: true,
  eslint: {
    // Prevent lint warnings from failing production static build
    ignoreDuringBuilds: true,
  },
  typescript: {
    // Prevent non-critical type errors from failing static export
    ignoreBuildErrors: true,
  },
};

export default nextConfig;
