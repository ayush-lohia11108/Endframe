import { Link } from "react-router-dom";
import {
  ArrowLeft,
  ArrowRight,
  Link2,
  MessageSquareText,
  QrCode,
  Shield,
} from "lucide-react";

const SCANNERS = [
  {
    title: "URL Scanner",
    description: "Inspect suspicious URLs or addresses without ever opening the link.",
    href: "/scanner/url",
    icon: <Link2 className="h-5 w-5" />,
  },
  {
    title: "Message Scanner",
    description:
      "Analyse pasted email, SMS, or chat text and .txt files for phishing signals.",
    href: "/scanner/message",
    icon: <MessageSquareText className="h-5 w-5" />,
  },
  {
    title: "QR Code Scanner",
    description: "Decode QR payloads via camera and inspect destinations safely.",
    href: "/scanner/qr",
    icon: <QrCode className="h-5 w-5" />,
  },
];

export function DashboardPage() {
  return (
    <div className="dark min-h-screen bg-background text-foreground">
      <div className="mx-auto flex min-h-screen max-w-4xl flex-col items-center justify-center gap-8 px-4 py-12">
        <div className="flex items-center gap-3">
          <Shield className="h-10 w-10 text-emerald-400" />
          <span className="text-2xl font-bold tracking-tight">PhishGuard AI</span>
        </div>

        <div className="max-w-lg text-center">
          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">
            Scanner Dashboard
          </h1>
          <p className="mt-3 text-muted-foreground">
            Choose a scanner below to inspect suspicious links, messages, or QR codes.
          </p>
        </div>

        <div className="grid w-full gap-4 sm:grid-cols-3">
          {SCANNERS.map((scanner) => (
            <Link
              key={scanner.href}
              to={scanner.href}
              className="group flex flex-col justify-between rounded-xl border border-border bg-card p-6 transition-all hover:border-emerald-500/40 hover:shadow-lg hover:shadow-emerald-500/5"
            >
              <div>
                <div className="mb-4 inline-flex rounded-lg bg-emerald-500/10 p-2.5 text-emerald-400">
                  {scanner.icon}
                </div>
                <h2 className="text-lg font-semibold">{scanner.title}</h2>
                <p className="mt-2 text-sm text-muted-foreground">
                  {scanner.description}
                </p>
              </div>
              <span className="mt-5 inline-flex items-center gap-1.5 text-sm font-medium text-emerald-400 transition-colors group-hover:text-emerald-300">
                Open Scanner
                <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" />
              </span>
            </Link>
          ))}
        </div>

        <Link
          to="/"
          className="inline-flex items-center gap-2 rounded-lg border border-border px-5 py-2.5 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Home
        </Link>
      </div>
    </div>
  );
}
