import { ShieldX } from "lucide-react";

// Rendered with HTTP 403 whenever a page calls forbidden() (invalid or used-up links).
export default function Forbidden() {
  return (
    <div className="mx-auto flex min-h-[60vh] max-w-3xl flex-col items-start justify-center px-6 py-24">
      <span className="flex h-11 w-11 items-center justify-center rounded-full bg-white/70 text-accent ring-1 ring-neutral-300/70">
        <ShieldX size={22} />
      </span>
      <p className="eyebrow mt-6">403 · Forbidden</p>
      <h1 className="mt-3 font-serif text-4xl md:text-5xl tracking-tight">
        This link is no longer valid
      </h1>
      <p className="mt-4 text-neutral-500">Ask the person who sent it for a new one.</p>
    </div>
  );
}
