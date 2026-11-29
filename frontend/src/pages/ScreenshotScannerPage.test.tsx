import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import type { ScreenshotAnalysisResponse } from "../types/api";
import { ScreenshotScannerPage } from "./ScreenshotScannerPage";

const PNG_HEADER = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
const JPEG_HEADER = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);

function makeMockFile(bytes: Uint8Array, name: string, type: string): File {
  const buffer = bytes.slice().buffer;
  const file = new File([buffer], name, { type });
  if (typeof file.slice !== "function" || !file.slice(0, 8).arrayBuffer) {
    Object.defineProperty(file, "slice", {
      value: (start = 0, end = bytes.length) => ({
        arrayBuffer: async () => bytes.slice(start, end).buffer,
      }),
    });
  }
  return file;
}

const MOCK_RESPONSE: ScreenshotAnalysisResponse = {
  image_format: "png",
  phash_hex: "a1b2c3d4e5f60718",
  ocr_status: "available",
  extracted_urls: ["https://paypal-login-check.xyz/auth"],
  image_dimensions: { width: 1280, height: 720 },
  ocr_excerpt: "PayPal Security Alert: Verify your password immediately.",
  message_indicators: {
    urgency_detected: true,
    credential_request_detected: true,
    financial_request_detected: false,
    suspicious_phrases: ["account suspended", "verify your password"],
  },
  phash_match: {
    matched: true,
    brand: "PayPal",
    distance: 4,
    threshold: 10,
    references_checked: 2,
  },
  report: {
    incident_id: "inc_shottest123456",
    executive_summary: "High-risk phishing screenshot detected.",
    risk_score: 78,
    severity: "high",
    confidence_score: 0.85,
    confidence_level: "high",
    evidence_quality: "high",
    threat_classification: "likely_phishing",
    model_probabilities: {},
    suspected_brand: "PayPal",
    evidence: [
      {
        id: "ev_s1",
        source: "screenshot",
        category: "visual_phash_similarity",
        detail: "pHash matched PayPal within Hamming distance 4.",
        weight: 0.54,
        indicator_only: true,
      },
      {
        id: "ev_u1",
        source: "url",
        category: "suspicious_tld",
        detail: "Suspicious .xyz TLD.",
        weight: 0.45,
        indicator_only: true,
      },
    ],
    attack_graph: {
      nodes: [
        { id: "n1", type: "screenshot", label: "Uploaded Screenshot", evidence_ids: ["ev_s1"], metadata: {} },
        { id: "n2", type: "url", label: "paypal-login-check.xyz", evidence_ids: ["ev_u1"], metadata: {} },
      ],
      edges: [
        {
          id: "e1",
          source: "n1",
          target: "n2",
          relation: "extracts_url",
          evidence_ids: ["ev_u1"],
        },
      ],
    },
    attacker_intent: {
      primary_objective: "credential_harvesting",
      supporting_evidence_ids: ["ev_s1", "ev_u1"],
      label: "hypothesis_not_proof",
      disclaimer: "Analytical hypothesis inferred from static indicators.",
    },
    explanation: {
      headline: "High risk detected (78/100)",
      narrative: "Strong warning signs detected in OCR text, URL, and pHash.",
      attacker_intent_hypothesis: "Credential harvesting hypothesis.",
      recommended_action: "Do not enter passwords.",
      confidence_note: "Static analysis without live fetching.",
      generation_mode: "rule_fallback",
    },
    osint_findings: [],
    recommended_actions: ["Do not enter credentials into suspicious pages."],
    limitations: ["Static OCR and pHash inspection only."],
    source_provenance: ["screenshot_phash", "ocr:available", "url_static_analyzer"],
    external_reputation_status: "not_checked",
  },
};

describe("ScreenshotScannerPage", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    if (typeof URL.createObjectURL !== "function") {
      URL.createObjectURL = vi.fn(() => "blob:mock-screenshot-url");
    } else {
      vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock-screenshot-url");
    }
    if (typeof URL.revokeObjectURL !== "function") {
      URL.revokeObjectURL = vi.fn();
    } else {
      vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    }
  });

  afterEach(() => {
    cleanup();
  });

  it("renders screenshot scanner page with disabled Scan Screenshot button initially", () => {
    render(<ScreenshotScannerPage onOpenIncident={vi.fn()} />);
    expect(screen.getByText(/Screenshot OCR & Visual Similarity Scanner/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Scan Screenshot/i })).toBeDisabled();
  });

  it("accepts PNG and JPEG uploads, renders preview, and does not auto-submit", async () => {
    const spy = vi.spyOn(api, "analyzeScreenshot").mockResolvedValue(MOCK_RESPONSE);
    render(<ScreenshotScannerPage onOpenIncident={vi.fn()} />);

    const input = screen.getByLabelText("Screenshot image file") as HTMLInputElement;
    fireEvent.change(input, {
      target: { files: [makeMockFile(PNG_HEADER, "login.png", "image/png")] },
    });

    await waitFor(() => {
      expect(screen.getByText("login.png")).toBeInTheDocument();
    });
    expect(screen.getByAltText("Preview of login.png")).toBeInTheDocument();
    expect(spy).not.toHaveBeenCalled();

    fireEvent.change(input, {
      target: { files: [makeMockFile(JPEG_HEADER, "email.jpg", "image/jpeg")] },
    });
    await waitFor(() => {
      expect(screen.getByText("email.jpg")).toBeInTheDocument();
    });
    expect(spy).not.toHaveBeenCalled();
  });

  it("rejects invalid format, empty files, and oversized files", async () => {
    render(<ScreenshotScannerPage onOpenIncident={vi.fn()} />);
    const input = screen.getByLabelText("Screenshot image file") as HTMLInputElement;

    const pdfBytes = new TextEncoder().encode("%PDF-1.7 fake");
    fireEvent.change(input, {
      target: { files: [makeMockFile(pdfBytes, "evil.png", "image/png")] },
    });
    await waitFor(() => {
      expect(screen.getByText(/Only valid PNG and JPEG\/JPG images are accepted/i)).toBeInTheDocument();
    });

    fireEvent.change(input, {
      target: { files: [makeMockFile(new Uint8Array(0), "empty.png", "image/png")] },
    });
    await waitFor(() => {
      expect(screen.getByText(/empty \(0 bytes\)/i)).toBeInTheDocument();
    });

    const bigFile = makeMockFile(PNG_HEADER, "huge.png", "image/png");
    Object.defineProperty(bigFile, "size", { value: 5 * 1024 * 1024 + 100 });
    fireEvent.change(input, { target: { files: [bigFile] } });
    await waitFor(() => {
      expect(screen.getByText(/exceeds the 5 MB maximum upload limit/i)).toBeInTheDocument();
    });
  });

  it("calls api.analyzeScreenshot, prevents duplicate submissions, renders full result, and navigates", async () => {
    let resolvePromise!: (val: ScreenshotAnalysisResponse) => void;
    const pending = new Promise<ScreenshotAnalysisResponse>((resolve) => {
      resolvePromise = resolve;
    });
    const spy = vi.spyOn(api, "analyzeScreenshot").mockReturnValue(pending);
    const onOpenIncident = vi.fn();
    const onSendToInvestigate = vi.fn();

    render(
      <ScreenshotScannerPage
        onOpenIncident={onOpenIncident}
        onSendToInvestigate={onSendToInvestigate}
      />
    );

    const input = screen.getByLabelText("Screenshot image file") as HTMLInputElement;
    fireEvent.change(input, {
      target: { files: [makeMockFile(PNG_HEADER, "phish.png", "image/png")] },
    });
    await waitFor(() => expect(screen.getByRole("button", { name: /Scan Screenshot/i })).toBeEnabled());

    const scanBtn = screen.getByRole("button", { name: /Scan Screenshot/i });
    fireEvent.click(scanBtn);
    fireEvent.click(scanBtn);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/Scanning Screenshot\.\.\./i)).toBeInTheDocument();

    resolvePromise(MOCK_RESPONSE);

    await waitFor(() => {
      expect(screen.getAllByText("inc_shottest123456").length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByText("https://paypal-login-check.xyz/auth")).toBeInTheDocument();
    expect(screen.getByText(/PayPal Security Alert/i)).toBeInTheDocument();
    expect(screen.getByText(/Matched curated/i)).toBeInTheDocument();
    expect(screen.getByText(/PhishingDNA Attack Graph/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Incident View/i }));
    expect(onOpenIncident).toHaveBeenCalledWith("inc_shottest123456");

    fireEvent.click(screen.getByRole("button", { name: /Full Investigation/i }));
    expect(onSendToInvestigate).toHaveBeenCalledWith("https://paypal-login-check.xyz/auth");

    fireEvent.click(screen.getByRole("button", { name: /Scan Another Screenshot/i }));
    expect(screen.queryByText("https://paypal-login-check.xyz/auth")).not.toBeInTheDocument();
  });

  it("renders OCR unavailable state, backend offline error, and reset", async () => {
    const unavailableResp: ScreenshotAnalysisResponse = {
      ...MOCK_RESPONSE,
      ocr_status: "unavailable",
      extracted_urls: [],
      ocr_excerpt: null,
      message_indicators: null,
    };
    const spy = vi.spyOn(api, "analyzeScreenshot").mockResolvedValueOnce(unavailableResp);
    render(<ScreenshotScannerPage onOpenIncident={vi.fn()} />);

    const input = screen.getByLabelText("Screenshot image file") as HTMLInputElement;
    fireEvent.change(input, {
      target: { files: [makeMockFile(PNG_HEADER, "shot.png", "image/png")] },
    });
    await waitFor(() => expect(screen.getByRole("button", { name: /Scan Screenshot/i })).toBeEnabled());

    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));
    await waitFor(() => {
      expect(screen.getByText(/Tesseract OCR is unavailable in this environment/i)).toBeInTheDocument();
    });

    // Backend offline error
    spy.mockRejectedValueOnce(new Error("Unable to reach PhishGuard backend at http://127.0.0.1:8000."));
    fireEvent.click(screen.getByRole("button", { name: /Scan Screenshot/i }));
    await waitFor(() => {
      expect(screen.getByText(/Unable to reach PhishGuard backend/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Reset Scanner/i }));
    expect(screen.queryByText(/Unable to reach PhishGuard backend/i)).not.toBeInTheDocument();
    expect(screen.queryByText("shot.png")).not.toBeInTheDocument();
  });
});
