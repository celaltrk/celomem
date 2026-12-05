import { headers } from "next/headers";
import { CheckCircle2, Circle, XCircle } from "lucide-react";
import { healthReport } from "@/lib/celomem/health";

// The server's home page. Visitors only ever get share and upload links, so
// this is for the owner: while something is missing it shows a setup
// checklist (no secrets), and once everything works just a short note.

export const dynamic = "force-dynamic";

export default async function Home() {
  const report = await healthReport(false);
  const requestHeaders = await headers();
  const host = requestHeaders.get("x-forwarded-host") ?? requestHeaders.get("host") ?? "this-server";
  const proto = requestHeaders.get("x-forwarded-proto") ?? (host.startsWith("localhost") ? "http" : "https");
  const origin = `${proto}://${host}`;

  return (
    <main className="mx-auto flex min-h-screen max-w-2xl flex-col justify-center px-6 py-24">
      <p className="eyebrow">celomem</p>
      <h1 className="mt-3 font-serif text-4xl tracking-tight md:text-5xl">
        {report.ready ? "End-to-end encrypted file sharing" : "Almost there"}
      </h1>

      {report.ready ? (
        <p className="mt-5 text-neutral-600">
          Files shared through this server are encrypted before they leave the sender&apos;s computer.
          If someone sent you a link, open it exactly as you received it.
        </p>
      ) : (
        <>
          <p className="mt-5 text-neutral-600">
            This celomem server still needs some configuration. Set the missing environment
            variables and redeploy; <code className="font-mono text-sm">celomem setup</code> writes
            them for you.
          </p>
          <ul className="mt-8 space-y-4">
            {report.checks.map((check) => (
              <li key={check.id} className="flex gap-3">
                <span className="mt-0.5 shrink-0">
                  {check.ok ? (
                    <CheckCircle2 size={18} className="text-emerald-600" />
                  ) : check.required ? (
                    <XCircle size={18} className="text-red-700" />
                  ) : (
                    <Circle size={18} className="text-neutral-400" />
                  )}
                </span>
                <span>
                  <span className="font-medium">{LABELS[check.id]}</span>
                  <span className="text-neutral-500"> · {check.summary}</span>
                  {!check.ok && check.fix && (
                    <span className="mt-0.5 block text-sm text-neutral-500">{check.fix}</span>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}

      {report.ready && (
        <div className="mt-10 rounded-xl border border-neutral-300/70 bg-white/50 p-5 text-sm">
          <p className="eyebrow">Owner</p>
          <pre className="mt-3 overflow-x-auto font-mono text-neutral-700">
            pipx install celomem{"\n"}celomem connect {origin}
          </pre>
        </div>
      )}
    </main>
  );
}

const LABELS: Record<string, string> = {
  public_key: "Owner key",
  database: "Database",
  storage: "Storage",
  email: "Email",
  visitor_ip: "Visitor IPs",
};
