import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import type { QrAnalysisResponse } from "../types/api";
import { QrScannerPage } from "./QrScannerPage";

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

const MOCK_RESPONSE: QrAnalysisResponse = {
  image_format: "png",
  payload_type: "url",
  payload_category: "http_url",
  decoded_payload: "https://sbi-login-check.xyz/kyc",
  report: {
    incident_id: "inc_qrtest12345678",
    executive_summary: "High-risk phishing QR URL detected.",
    risk_score: 74,
    severity: "high",
    confidence_score: 0.82,
    confidence_level: "high",
    evidence_quality: "medium",
    threat_classification: "likely_phishing",
    model_probabilities: {},
    suspected_brand: "SBI",
    evidence: [
      {
        id: "ev_qr1",
        source: "qr",
        category: "qr_url_payload",
        detail: "QR code decoded to URL 'https://sbi-login-check.xyz/kyc'.",
        weight: 0.08,
        indicator_only: true,
      },
      {
        id: "ev_brand1",
        source: "brand",
        category: "brand_impersonation",
        detail: "Domain references 'SBI' on a non-official domain.",
        weight: 0.78,
        indicator_only: true,
      },
    ],
    attack_graph: {
      nodes: [
        { id: "n1", type: "qr_code", label: "QR Image", evidence_ids: ["ev_qr1"], metadata: {} },
        { id: "n2", type: "url", label: "sbi-login-check.xyz", evidence_ids: ["ev_qr1"], metadata: {} },
      ],
      edges: [
        {
          id: "e1",
          source: "n1",
          target: "n2",
          relation: "decodes_to",
          evidence_ids: ["ev_qr1"],
        },
      ],
    },
    attacker_intent: {
      primary_objective: "credential_harvesting",
      supporting_evidence_ids: ["ev_brand1"],
      label: "hypothesis_not_proof",
      disclaimer: "Analytical hypothesis inferred from static indicators.",
    },
    explanation: {
      headline: "Likely phishing QR targeting SBI",
      narrative: "Static inspection detected brand impersonation on a suspicious domain.",
      attacker_intent_hypothesis: "Credential harvesting hypothesis.",
      recommended_action: "Do not open the decoded URL.",
      confidence_note: "Static analysis without live fetching.",
      generation_mode: "rule_fallback",
    },
    osint_findings: [],
    recommended_actions: [
      "Do not open suspicious destinations.",
      "Verify the source of the QR code.",
    ],
    limitations: ["Static QR inspection does not visit decoded destinations."],
    source_provenance: ["qr_opencv_decoder", "url_static_analyzer", "brand_analyzer"],
    external_reputation_status: "not_checked",
  },
};

describe("QrScannerPage", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    if (typeof URL.createObjectURL !== "function") {
      URL.createObjectURL = vi.fn(() => "blob:mock-preview-url");
    } else {
      vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock-preview-url");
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

  it("renders QR scanner page with static safety notice and disabled Scan QR button initially", () => {
    render(<QrScannerPage onOpenIncident={vi.fn()} />);
    expect(screen.getByText("QR Code Scanner")).toBeInTheDocument();
    expect(screen.getByText(/does not guarantee the safety of a destination/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Scan QR/i })).toBeDisabled();
  });

  it("accepts PNG and JPEG uploads, shows preview, and does not auto-submit", async () => {
    const analyzeSpy = vi.spyOn(api, "analyzeQr").mockResolvedValue(MOCK_RESPONSE);
    render(<QrScannerPage onOpenIncident={vi.fn()} />);

    const input = screen.getByLabelText("QR code image file") as HTMLInputElement;
    const pngFile = makeMockFile(PNG_HEADER, "sample.png", "image/png");
    fireEvent.change(input, { target: { files: [pngFile] } });

    await waitFor(() => {
      expect(screen.getByText("sample.png")).toBeInTheDocument();
    });
    expect(screen.getByAltText("Preview of sample.png")).toBeInTheDocument();
    expect(analyzeSpy).not.toHaveBeenCalled();

    const jpgFile = makeMockFile(JPEG_HEADER, "photo.jpg", "image/jpeg");
    fireEvent.change(input, { target: { files: [jpgFile] } });

    await waitFor(() => {
      expect(screen.getByText("photo.jpg")).toBeInTheDocument();
    });
    expect(analyzeSpy).not.toHaveBeenCalled();
  });

  it("rejects disguised invalid files, empty files, and oversized files", async () => {
    render(<QrScannerPage onOpenIncident={vi.fn()} />);
    const input = screen.getByLabelText("QR code image file") as HTMLInputElement;

    // PDF disguised as PNG
    const pdfBytes = new TextEncoder().encode("%PDF-1.7 fake");
    fireEvent.change(input, {
      target: { files: [makeMockFile(pdfBytes, "evil.png", "image/png")] },
    });
    await waitFor(() => {
      expect(screen.getByText(/Only valid PNG and JPEG\/JPG images are accepted/i)).toBeInTheDocument();
    });

    // Empty file
    fireEvent.change(input, {
      target: { files: [makeMockFile(new Uint8Array(0), "empty.png", "image/png")] },
    });
    await waitFor(() => {
      expect(screen.getByText(/empty \(0 bytes\)/i)).toBeInTheDocument();
    });

    // Oversized (> 5 MB)
    const bigFile = makeMockFile(PNG_HEADER, "huge.png", "image/png");
    Object.defineProperty(bigFile, "size", { value: 5 * 1024 * 1024 + 100 });
    fireEvent.change(input, { target: { files: [bigFile] } });
    await waitFor(() => {
      expect(screen.getByText(/exceeds the 5 MB maximum upload limit/i)).toBeInTheDocument();
    });
  });

  it("submits via api.analyzeQr, prevents duplicate submissions, renders report, and navigates to incident", async () => {
    let resolvePromise!: (val: QrAnalysisResponse) => void;
    const pending = new Promise<QrAnalysisResponse>((resolve) => {
      resolvePromise = resolve;
    });
    const analyzeSpy = vi.spyOn(api, "analyzeQr").mockReturnValue(pending);
    const onOpenIncident = vi.fn();

    render(<QrScannerPage onOpenIncident={onOpenIncident} />);
    const input = screen.getByLabelText("QR code image file") as HTMLInputElement;
    const pngFile = makeMockFile(PNG_HEADER, "phish.png", "image/png");
    fireEvent.change(input, { target: { files: [pngFile] } });

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Scan QR/i })).toBeEnabled();
    });

    const scanBtn = screen.getByRole("button", { name: /Scan QR/i });
    fireEvent.click(scanBtn);
    fireEvent.click(scanBtn); // duplicate click while loading

    expect(analyzeSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/Scanning QR\.\.\./i)).toBeInTheDocument();

    resolvePromise(MOCK_RESPONSE);

    await waitFor(() => {
      expect(screen.getAllByText("inc_qrtest12345678").length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByText("https://sbi-login-check.xyz/kyc")).toBeInTheDocument();
    expect(screen.getByText(/Suspected impersonation of SBI/i)).toBeInTheDocument();
    expect(screen.getByText(/PhishingDNA Attack Graph/i)).toBeInTheDocument();

    // Navigate to Incident View
    fireEvent.click(screen.getByRole("button", { name: /Incident View/i }));
    expect(onOpenIncident).toHaveBeenCalledWith("inc_qrtest12345678");

    // Scan another QR / Reset
    fireEvent.click(screen.getByRole("button", { name: /Scan Another QR Code/i }));
    expect(screen.queryByText("inc_qrtest12345678")).not.toBeInTheDocument();
    expect(screen.queryByText("phish.png")).not.toBeInTheDocument();
  });

  it("renders backend 422, 413, and offline errors cleanly and supports Reset Scanner", async () => {
    const analyzeSpy = vi.spyOn(api, "analyzeQr");
    render(<QrScannerPage onOpenIncident={vi.fn()} />);

    const input = screen.getByLabelText("QR code image file") as HTMLInputElement;
    const pngFile = makeMockFile(PNG_HEADER, "test.png", "image/png");
    fireEvent.change(input, { target: { files: [pngFile] } });
    await waitFor(() => expect(screen.getByRole("button", { name: /Scan QR/i })).toBeEnabled());

    // 422
    analyzeSpy.mockRejectedValueOnce(new Error("No readable QR code detected in the uploaded image."));
    fireEvent.click(screen.getByRole("button", { name: /Scan QR/i }));
    await waitFor(() => {
      expect(screen.getByText(/No readable QR code detected/i)).toBeInTheDocument();
    });

    // 413
    analyzeSpy.mockRejectedValueOnce(new Error("Uploaded image exceeds maximum allowed size of 5242880 bytes (5 MB)."));
    fireEvent.click(screen.getByRole("button", { name: /Scan QR/i }));
    await waitFor(() => {
      expect(screen.getByText(/exceeds maximum allowed size/i)).toBeInTheDocument();
    });

    // Offline
    analyzeSpy.mockRejectedValueOnce(new Error("Unable to reach PhishGuard backend at http://127.0.0.1:8000."));
    fireEvent.click(screen.getByRole("button", { name: /Scan QR/i }));
    await waitFor(() => {
      expect(screen.getByText(/Unable to reach PhishGuard backend/i)).toBeInTheDocument();
    });

    // Reset clears error and file
    fireEvent.click(screen.getByRole("button", { name: /Reset Scanner/i }));
    expect(screen.queryByText(/Unable to reach PhishGuard backend/i)).not.toBeInTheDocument();
    expect(screen.queryByText("test.png")).not.toBeInTheDocument();
  });
});
