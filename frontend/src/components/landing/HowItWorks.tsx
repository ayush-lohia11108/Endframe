import { ClipboardPaste, Cpu, FileCheck } from "lucide-react";
import type { ReactNode } from "react";

interface StepProps {
  step: number;
  icon: ReactNode;
  title: string;
  description: string;
}

function Step({ step, icon, title, description }: StepProps) {
  return (
    <div className="relative flex flex-col items-center text-center">
      {/* Step number */}
      <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-emerald-500/10 text-emerald-400 ring-1 ring-emerald-500/20">
        {icon}
      </div>
      <span className="mb-2 inline-flex h-7 w-7 items-center justify-center rounded-full bg-muted text-xs font-bold text-muted-foreground">
        {step}
      </span>
      <h3 className="text-lg font-semibold">{title}</h3>
      <p className="mt-2 max-w-xs text-sm leading-relaxed text-muted-foreground">
        {description}
      </p>
    </div>
  );
}

const STEPS: StepProps[] = [
  {
    step: 1,
    icon: <ClipboardPaste className="h-6 w-6" />,
    title: "Paste Suspicious Content",
    description:
      "Drop in a URL you don't trust or paste the full text of a suspicious email, SMS, or chat message.",
  },
  {
    step: 2,
    icon: <Cpu className="h-6 w-6" />,
    title: "Automated Analysis",
    description:
      "PhishGuard runs static signal extraction, domain analysis, text classification, and evidence correlation — instantly.",
  },
  {
    step: 3,
    icon: <FileCheck className="h-6 w-6" />,
    title: "Review Your Phishing DNA Report",
    description:
      "Get a structured report with risk score, evidence, attack-strategy inference, and clear safe next steps.",
  },
];

export function HowItWorks() {
  return (
    <section id="how-it-works" className="scroll-mt-20 py-20 sm:py-28">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-2xl text-center">
          <h2 className="text-3xl font-bold tracking-tight sm:text-4xl">
            How It Works
          </h2>
          <p className="mt-4 text-lg text-muted-foreground">
            Three steps from suspicion to clarity.
          </p>
        </div>

        <div className="mx-auto mt-14 grid max-w-4xl gap-12 sm:grid-cols-3 sm:gap-8">
          {STEPS.map((s) => (
            <Step key={s.step} {...s} />
          ))}
        </div>

        {/* Connector lines (desktop only) */}
        <div className="mx-auto mt-0 hidden max-w-4xl sm:block">
          <div className="relative h-0.5">
            <div className="absolute left-[16.7%] right-[16.7%] top-0 h-px border-t border-dashed border-emerald-500/30" />
          </div>
        </div>
      </div>
    </section>
  );
}
