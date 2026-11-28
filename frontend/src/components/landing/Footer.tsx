import { Shield } from "lucide-react";

const FOOTER_LINKS = [
  { label: "Capabilities", href: "#capabilities" },
  { label: "Phishing DNA", href: "#phishing-dna" },
  { label: "How It Works", href: "#how-it-works" },
  { label: "Limitations", href: "#limitations" },
];

export function Footer() {
  return (
    <footer className="border-t border-border/40 bg-background">
      <div className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8">
        <div className="flex flex-col items-center gap-6 sm:flex-row sm:justify-between">
          {/* Brand */}
          <div className="flex items-center gap-2.5">
            <Shield className="h-5 w-5 text-emerald-400" />
            <span className="text-sm font-bold tracking-tight">PhishGuard AI</span>
          </div>

          {/* Nav */}
          <nav className="flex flex-wrap items-center justify-center gap-x-6 gap-y-2">
            {FOOTER_LINKS.map((link) => (
              <a
                key={link.href}
                href={link.href}
                className="text-sm text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {link.label}
              </a>
            ))}
          </nav>
        </div>

        {/* Bottom line */}
        <div className="mt-8 border-t border-border/40 pt-6 text-center">
          <p className="text-xs text-muted-foreground">
            Built by{" "}
            <a
              href="https://github.com/endframe-exe/Hackathon"
              target="_blank"
              rel="noopener noreferrer"
              className="font-medium text-emerald-400/80 underline-offset-4 transition-colors hover:text-emerald-400 hover:underline"
            >
              ENDFRAME
            </a>{" "}
            for the 13th Protocol — An AI Hackathon 2026.
          </p>
          <p className="mt-1 text-xs text-muted-foreground/60">
            PhishGuard AI provides probabilistic analysis and does not guarantee
            threat detection or safety.
          </p>
        </div>
      </div>
    </footer>
  );
}
