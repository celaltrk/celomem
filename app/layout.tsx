import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "celomem", template: "%s · celomem" },
  description: "End-to-end encrypted file sharing",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
