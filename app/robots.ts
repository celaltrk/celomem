import type { MetadataRoute } from "next";

// Share and upload pages are private; nothing here should be indexed.
export default function robots(): MetadataRoute.Robots {
  return { rules: [{ userAgent: "*", disallow: "/" }] };
}
