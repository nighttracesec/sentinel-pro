import type { MetadataRoute } from 'next';

export const siteUrl =
  process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app';

export default function sitemap(): MetadataRoute.Sitemap {
  const now = new Date();
  return [
    { url: `${siteUrl}/`, lastModified: now, changeFrequency: 'daily', priority: 1 },
    { url: `${siteUrl}/sentinel-cloud`, lastModified: now, changeFrequency: 'weekly', priority: 0.9 },
    { url: `${siteUrl}/cli`, lastModified: now, changeFrequency: 'weekly', priority: 0.9 },
    { url: `${siteUrl}/sentinel-audit`, lastModified: now, changeFrequency: 'weekly', priority: 0.9 },
    { url: `${siteUrl}/sentinel-oracle`, lastModified: now, changeFrequency: 'monthly', priority: 0.8 },
    { url: `${siteUrl}/noartex`, lastModified: now, changeFrequency: 'daily', priority: 0.95 },
    { url: `${siteUrl}/sigweld`, lastModified: now, changeFrequency: 'weekly', priority: 0.9 },
    { url: `${siteUrl}/nighttrace`, lastModified: now, changeFrequency: 'weekly', priority: 0.85 },
    { url: `${siteUrl}/policies`, lastModified: now, changeFrequency: 'monthly', priority: 0.4 },
  ];
}
