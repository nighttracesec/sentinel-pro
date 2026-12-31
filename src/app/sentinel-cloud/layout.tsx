import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Sentinel Cloud | GitHub Pull Request Security Scanner",
  description:
    "Sentinel Cloud is the web product for GitHub pull-request and repository security analysis. Review Sentinel findings alongside separate GitHub check and Code Scanning evidence.",
  keywords: ["GitHub pull request security", "PR security scanner", "software supply chain security", "CI/CD security", "Sentinel Cloud"],
  alternates: { canonical: "/sentinel-cloud" },
  openGraph: {
    title: "Sentinel Cloud | GitHub Pull Request Security Scanner",
    description:
      "Analyze GitHub pull requests with Sentinel Cloud and review GitHub checks and Code Scanning evidence separately from Sentinel's own findings.",
    url: "https://sentinel-psi-nine.vercel.app/sentinel-cloud",
  },
};

export default function SentinelCloudLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return <>{children}</>;
}
