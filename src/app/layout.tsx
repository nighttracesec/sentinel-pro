import type { Metadata } from "next";
import "./globals.css";

import SoundEngine from "@/components/SoundEngine";
import SentryBoundary from "@/components/SentryBoundary";
import CookieConsent from "@/components/CookieConsent";

export const siteUrl =
  process.env.NEXT_PUBLIC_APP_URL || "https://sentinel-psi-nine.vercel.app";

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  applicationName: "Sentinel Security Platform",
  alternates: { canonical: "/" },
  title: {
    default: "Sentinel — Advanced DevSecOps & Security Intelligence Platform | javier20dev25",
    template: "%s | Sentinel by javier20dev25",
  },
  description:
    "Sentinel is an advanced software security and DevSecOps platform developed by javier20dev25. Includes Sentinel Cloud (PR audits), Sentinel CLI (local & CI SAST), Sentinel Audit (evidence-driven triage), and Sentinel Oracle (hardware-isolated merge authorization).",
  keywords: [
    "Sentinel",
    "javier20dev25",
    "Sentinel Security",
    "Sentinel Cloud",
    "Sentinel DevSecOps",
    "Sentinel SAST",
    "Sentinel CLI",
    "Sentinel Audit",
    "Sentinel Oracle",
    "AI coding agents",
    "supply chain security",
    "PR audit",
    "threat intelligence",
    "security scanner",
    "CI/CD security",
    "CodeQL",
    "Semgrep",
    "GitHub Actions security",
    "merge authorization",
    "NOARTEX",
    "NOARTEX GitHub",
    "NIGHTTRACE",
    "NIGHTTRACE Security Intelligence",
  ],
  authors: [{ name: "javier20dev25", url: "https://github.com/javier20dev25" }],
  creator: "javier20dev25",
  publisher: "Sentinel Security (javier20dev25)",
  openGraph: {
    type: "website",
    url: siteUrl,
    siteName: "Sentinel by javier20dev25",
    title: "Sentinel — Advanced DevSecOps & Security Intelligence Platform | javier20dev25",
    description:
      "Official home of Sentinel by javier20dev25: Sentinel Cloud, Sentinel CLI, Sentinel Audit, and Sentinel Oracle for complete supply-chain, SAST, and merge protection.",
    images: [
      {
        url: `${siteUrl}/brand/logo.png`,
        width: 512,
        height: 512,
        alt: "Sentinel Logo — by javier20dev25",
      },
    ],
    locale: "en_US",
  },
  twitter: {
    card: "summary_large_image",
    title: "Sentinel — Advanced DevSecOps Platform | javier20dev25",
    description:
      "Software security ecosystem by javier20dev25: Sentinel Cloud, CLI, Audit, and Oracle.",
    images: [`${siteUrl}/brand/logo.png`],
    creator: "@javier20dev25",
  },
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      "max-image-preview": "large",
      "max-snippet": -1,
      "max-video-preview": -1,
    },
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  const structuredData = {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "WebSite",
        "@id": `${siteUrl}/#website`,
        name: "Sentinel",
        alternateName: [
          "Sentinel Security",
          "Sentinel Platform",
          "Sentinel Cloud",
          "Sentinel DevSecOps",
          "Sentinel by javier20dev25",
          "javier20dev25 Sentinel"
        ],
        url: siteUrl,
        publisher: { "@id": `${siteUrl}/#organization` },
        creator: { "@id": "https://github.com/javier20dev25" }
      },
      {
        "@type": "Person",
        "@id": "https://github.com/javier20dev25",
        name: "Javier Astaroth",
        alternateName: "javier20dev25",
        url: "https://github.com/javier20dev25",
        jobTitle: "Security Engineer & Software Architect",
        sameAs: [
          "https://github.com/javier20dev25",
          siteUrl
        ]
      },
      {
        "@type": "Organization",
        "@id": `${siteUrl}/#organization`,
        name: "Sentinel",
        alternateName: [
          "Sentinel Security Ecosystem",
          "Sentinel Security Platform",
          "Sentinel Cloud Security"
        ],
        url: siteUrl,
        logo: `${siteUrl}/brand/logo.png`,
        founder: { "@id": "https://github.com/javier20dev25" },
        sameAs: [
          "https://github.com/javier20dev25",
          "https://github.com/javier20dev25/sentinel-cloud",
          "https://github.com/javier20dev25/Sentinel",
          "https://github.com/javier20dev25/sentinel-cli",
          "https://github.com/javier20dev25/sentinel-audit",
          "https://github.com/javier20dev25/sentinel-oracle",
          "https://github.com/javier20dev25/sigweld"
        ]
      },
      {
        "@type": "SoftwareApplication",
        "@id": `${siteUrl}/#software`,
        name: "Sentinel Platform",
        applicationCategory: "SecurityApplication, DeveloperApplication",
        operatingSystem: "Linux, macOS, Windows",
        description: "DevSecOps platform featuring SAST, PR scanning, supply chain threat correlation, and hardware-isolated merge authorization.",
        url: siteUrl,
        author: { "@id": "https://github.com/javier20dev25" },
        offers: {
          "@type": "Offer",
          price: "0",
          priceCurrency: "USD"
        }
      }
    ],
  };

  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col">
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(structuredData) }}
        />
        <SoundEngine />
        <SentryBoundary>{children}</SentryBoundary>
        <CookieConsent />
      </body>
    </html>
  );
}
