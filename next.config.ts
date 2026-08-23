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
};

export default nextConfig;
