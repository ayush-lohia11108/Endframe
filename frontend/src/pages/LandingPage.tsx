import { Navbar } from "@/components/landing/Navbar";
import { HeroSection } from "@/components/landing/HeroSection";
import { CapabilitiesGrid } from "@/components/landing/CapabilitiesGrid";
import { PhishingDnaPreview } from "@/components/landing/PhishingDnaPreview";
import { HowItWorks } from "@/components/landing/HowItWorks";
import { LimitationsCallout } from "@/components/landing/LimitationsCallout";
import { Footer } from "@/components/landing/Footer";

export function LandingPage() {
  return (
    <div className="dark min-h-screen bg-background text-foreground">
      <Navbar />
      <main>
        <HeroSection />
        <CapabilitiesGrid />
        <PhishingDnaPreview />
        <HowItWorks />
        <LimitationsCallout />
      </main>
      <Footer />
    </div>
  );
}
