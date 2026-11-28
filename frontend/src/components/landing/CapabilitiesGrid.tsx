import { Link } from "react-router-dom";
import {
  Link2,
  MessageSquareText,
  QrCode,
  ImageUp,
  ArrowRight,
} from "lucide-react";
import type { ReactNode } from "react";

interface CapabilityCardProps {
  icon: ReactNode;
  title: string;
  description: string;
  badge?: string;
  available: boolean;
  href?: string;
}

function CapabilityCard({ icon, title, description, badge, available, href }: CapabilityCardProps) {
  const content = (
    <>
      {badge && (
        <span className="absolute right-4 top-4 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold text-amber-400">
          {badge}
        </span>
      )}
      <div
        className={`mb-4 inline-flex rounded-lg p-2.5 ${
          available ? "bg-emerald-500/10 text-emerald-400" : "bg-muted text-muted-foreground"
        }`}
      >
        {icon}
      </div>
      <h3 className="text-lg font-semibold">{title}</h3>
      <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{description}</p>
      {available && href && (
        <span className="mt-4 inline-flex items-center gap-1.5 text-sm font-medium text-emerald-400 transition-colors group-hover:text-emerald-300">
          Open Scanner <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" />
        </span>
      )}
    </>
  );

  const baseClasses = `group relative rounded-xl border p-6 transition-all ${
    available
      ? "border-border bg-card hover:border-emerald-500/40 hover:shadow-lg hover:shadow-emerald-500/5"
      : "border-dashed border-border/60 bg-card/50"
  }`;

  if (available && href) {
    return (
      <Link to={href} className={`${baseClasses} block cursor-pointer`}>
        {content}
      </Link>
    );
  }

  return <div className={baseClasses}>{content}</div>;
}

const CAPABILITIES: CapabilityCardProps[] = [
  {
    icon: <Link2 className="h-5 w-5" />,
    title: "URL Scanner",
    description:
      "Analyse suspicious URLs with static domain inspection, entropy analysis, homograph detection, and optional VirusTotal reputation lookups — without ever opening the link.",
    available: true,
    href: "/scanner/url",
  },
  {
    icon: <MessageSquareText className="h-5 w-5" />,
    title: "Message Scanner",
    description:
      "Paste a suspicious email, SMS, or chat message. PhishGuard extracts embedded links, flags social-engineering patterns, and runs a text classifier to surface risk indicators.",
    available: true,
    href: "/scanner/message",
  },
  {
    icon: <QrCode className="h-5 w-5" />,
    title: "QR Code Scanner",
    description:
      "Point your camera at a QR code to decode its payload and analyse the destination URL — safely, without opening it on your device.",
    available: true,
    href: "/scanner/qr",
  },
  {
    icon: <ImageUp className="h-5 w-5" />,
    title: "Screenshot Upload",
    description:
      "Upload a screenshot of a suspicious page. OCR extracts visible text and basic image similarity checks flag possible brand impersonation.",
    badge: "Coming Soon",
    available: false,
  },
];

export function CapabilitiesGrid() {
  return (
    <section id="capabilities" className="scroll-mt-20 py-20 sm:py-28">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-2xl text-center">
          <h2 className="text-3xl font-bold tracking-tight sm:text-4xl">
            Multi-Channel Analysis
          </h2>
          <p className="mt-4 text-lg text-muted-foreground">
            Inspect phishing attempts across the channels attackers actually use.
          </p>
        </div>

        <div className="mx-auto mt-14 grid max-w-5xl gap-6 sm:grid-cols-2">
          {CAPABILITIES.map((cap) => (
            <CapabilityCard key={cap.title} {...cap} />
          ))}
        </div>
      </div>
    </section>
  );
}
