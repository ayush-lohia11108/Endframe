import { Link } from "react-router-dom";
import { ArrowLeft, Shield } from "lucide-react";

export function DashboardPage() {
  return (
    <div className="dark min-h-screen bg-background text-foreground">
      <div className="flex min-h-screen flex-col items-center justify-center gap-6 px-4">
        <div className="flex items-center gap-3">
          <Shield className="h-10 w-10 text-emerald-400" />
          <span className="text-2xl font-bold tracking-tight">PhishGuard AI</span>
        </div>

        <div className="max-w-md text-center">
          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">
            Scanner Dashboard
          </h1>
          <p className="mt-3 text-muted-foreground">
            Coming Next — URL Scanner and Message Scanner will be available here.
          </p>
        </div>

        <Link
          to="/"
          className="mt-4 inline-flex items-center gap-2 rounded-lg border border-border px-5 py-2.5 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Home
        </Link>
      </div>
    </div>
  );
}
