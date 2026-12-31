import type { MetadataRoute } from 'next';

export const siteUrl =
  process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app';

export default function robots(): MetadataRoute.Robots {
  return {
    rules: [
      {
        userAgent: '*',
        allow: '/',
        disallow: ['/dashboard', '/admin', '/settings', '/auth', '/guest', '/api'],
      },
    ],
    sitemap: `${siteUrl}/sitemap.xml`,
    host: siteUrl,
  };
}