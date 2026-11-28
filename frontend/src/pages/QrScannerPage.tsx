/**
 * QR Scanner Page — camera-based QR code reader with phishing analysis.
 *
 * Data flow: Camera → canvas → jsQR decode → service layer → ScanReport
 *
 * SECURITY: The decoded QR payload is treated as untrusted plain text.
 * It is NEVER auto-opened, redirected, fetched, or rendered as a link.
 *
 * VIDEO LIFECYCLE:
 * `startCamera` obtains the MediaStream, stores it in `streamRef`, and
 * transitions state to `"scanning"`. Once React commits the `<video>`
 * element in `"scanning"` state, a `useEffect` attaches `streamRef.current`
 * to `videoRef.current.srcObject`, starts playback, and kicks off the
 * `requestAnimationFrame` decode loop — avoiding any mount race condition.
 */

import { useState, useRef, useCallback, useEffect } from "react";
import { Link } from "react-router-dom";
import jsQR from "jsqr";
import {
  ArrowLeft,
  Shield,
  Camera,
  CameraOff,
  QrCode,
  ShieldCheck,
  ShieldAlert,
  Gauge,
  Tag,
  Search,
  Brain,
  ClipboardCheck,
  AlertTriangle,
  RefreshCw,
  XCircle,
  VideoOff,
  ShieldOff,
  Eye,
} from "lucide-react";
import type { RiskLevel } from "@/types/scan";
import type { QrScannerState, QrScanError, QrErrorCode } from "@/types/qrScanner";
import { scanQrPayload } from "@/services";

/* ── Risk-level styling helpers (mirror UrlScannerPage) ───────────── */

function riskColor(level: RiskLevel): string {
  switch (level) {
    case "Safe":
      return "emerald";
    case "Low Risk":
      return "sky";
    case "Medium Risk":
      return "amber";
    case "High Risk":
    case "Critical":
      return "red";
  }
}

function riskRingClass(level: RiskLevel): string {
  const c = riskColor(level);
  return c === "emerald"
    ? "text-emerald-500"
    : c === "sky"
      ? "text-sky-500"
      : c === "amber"
        ? "text-amber-500"
        : "text-red-500";
}

function riskBadgeClasses(level: RiskLevel): string {
  const c = riskColor(level);
  if (c === "emerald") return "border-emerald-500/20 bg-emerald-500/10 text-emerald-400";
  if (c === "sky") return "border-sky-500/20 bg-sky-500/10 text-sky-400";
  if (c === "amber") return "border-amber-500/20 bg-amber-500/10 text-amber-400";
  return "border-red-500/20 bg-red-500/10 text-red-400";
}

function riskTextClass(level: RiskLevel): string {
  const c = riskColor(level);
  if (c === "emerald") return "text-emerald-400";
  if (c === "sky") return "text-sky-400";
  if (c === "amber") return "text-amber-400";
  return "text-red-400";
}

function dotClass(level: RiskLevel): string {
  const c = riskColor(level);
  if (c === "emerald") return "bg-emerald-400";
  if (c === "sky") return "bg-sky-400";
  if (c === "amber") return "bg-amber-400";
  return "bg-red-400";
}

/* ── Camera-error classifier ──────────────────────────────────────── */

function classifyCameraError(err: unknown): QrScanError {
  if (err instanceof DOMException) {
    switch (err.name) {
      case "NotAllowedError":
        return {
          code: "PERMISSION_DENIED",
          message:
            "Camera access was denied. Please allow camera permissions in your browser settings and reload the page.",
        };
      case "NotFoundError":
        return {
          code: "NO_CAMERA",
          message:
            "No camera was found on this device. Please connect a camera and try again.",
        };
      case "NotReadableError":
      case "AbortError":
        return {
          code: "CAMERA_IN_USE",
          message:
            "The camera is already in use by another application. Close other apps using the camera and try again.",
        };
      case "SecurityError":
        return {
          code: "INSECURE_CONTEXT",
          message:
            "Camera access requires a secure context (HTTPS). Please access this page over HTTPS.",
        };
    }
  }

  // Check for insecure context (non-HTTPS on a non-localhost origin).
  if (typeof window !== "undefined" && !window.isSecureContext) {
    return {
      code: "INSECURE_CONTEXT",
      message:
        "Camera access requires a secure context (HTTPS). Please access this page over HTTPS or use localhost.",
    };
  }

  return {
    code: "UNKNOWN",
    message:
      err instanceof Error
        ? err.message
        : "An unexpected error occurred while accessing the camera.",
  };
}

function shouldFallbackCameraConstraints(err: unknown): boolean {
  if (!(err instanceof DOMException)) return true;
  return (
    err.name !== "NotAllowedError" &&
    err.name !== "NotFoundError" &&
    err.name !== "NotReadableError" &&
    err.name !== "SecurityError"
  );
}

/* ── Error-state icon & title helpers ─────────────────────────────── */

function errorIcon(code: QrErrorCode) {
  switch (code) {
    case "PERMISSION_DENIED":
      return <ShieldOff className="mx-auto h-10 w-10 text-red-400" />;
    case "NO_CAMERA":
    case "CAMERA_IN_USE":
      return <VideoOff className="mx-auto h-10 w-10 text-red-400" />;
    case "INSECURE_CONTEXT":
      return <ShieldAlert className="mx-auto h-10 w-10 text-amber-400" />;
    default:
      return <XCircle className="mx-auto h-10 w-10 text-red-400" />;
  }
}

const ERROR_TITLES: Record<QrErrorCode, string> = {
  PERMISSION_DENIED: "Camera Permission Denied",
  NO_CAMERA: "No Camera Found",
  CAMERA_IN_USE: "Camera Unavailable",
  INSECURE_CONTEXT: "Insecure Context",
  EMPTY_PAYLOAD: "Empty QR Code",
  UNREADABLE_QR: "Unreadable QR Code",
  API_ERROR: "Analysis Failed",
  UNKNOWN: "Something Went Wrong",
};

/* ── Page component ────────────────────────────────────────────────── */

export function QrScannerPage() {
  const [state, setState] = useState<QrScannerState>({ status: "idle" });

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number>(0);
  // Tracks whether the component is mounted so StrictMode double-effects and
  // async getUserMedia calls never leak or kill an active stream prematurely.
  const mountedRef = useRef(true);

  /* ── Cleanup helper ──────────────────────────────────────────────── */

  const stopCamera = useCallback(() => {
    if (rafRef.current) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = 0;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
  }, []);

  // Ensure camera is released only on true component unmount.
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      stopCamera();
    };
  }, [stopCamera]);

  /* ── Analyse decoded text via service layer ──────────────────────── */

  const analysePayload = useCallback(async (rawText: string) => {
    setState({ status: "analyzing", rawText });

    try {
      const report = await scanQrPayload({ raw_text: rawText });
      if (!mountedRef.current) return;

      if (report) {
        setState({ status: "success", rawText, report });
      } else {
        setState({ status: "empty", rawText });
      }
    } catch (err) {
      if (!mountedRef.current) return;
      const message =
        err instanceof Error ? err.message : "Analysis failed unexpectedly.";
      setState({
        status: "error",
        rawText,
        error: { code: "API_ERROR", message },
      });
    }
  }, []);

  /* ── QR decode loop (canvas + jsQR) ─────────────────────────────── */

  const startScanLoop = useCallback(() => {
    const video = videoRef.current;
    const canvas = canvasRef.current;
    if (!video || !canvas) return;

    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return;

    // Avoid scheduling duplicate loops if already running.
    if (rafRef.current) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = 0;
    }

    const scan = () => {
      if (!mountedRef.current || !streamRef.current) return;

      // Guard: only read frames once readyState >= 2 (HAVE_CURRENT_DATA) and dimensions exist.
      if (
        video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA ||
        video.videoWidth === 0 ||
        video.videoHeight === 0
      ) {
        rafRef.current = requestAnimationFrame(scan);
        return;
      }

      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imageData.data, imageData.width, imageData.height, {
        inversionAttempts: "attemptBoth",
      });

      if (code) {
        const rawText = code.data.trim();

        if (!rawText) {
          stopCamera();
          setState({
            status: "error",
            error: {
              code: "EMPTY_PAYLOAD",
              message:
                "The QR code was scanned successfully but contains no data.",
            },
          });
          return;
        }

        // Stop camera immediately upon valid decode and submit read-only payload.
        stopCamera();
        void analysePayload(rawText);
        return;
      }

      rafRef.current = requestAnimationFrame(scan);
    };

    rafRef.current = requestAnimationFrame(scan);
  }, [stopCamera, analysePayload]);

  /* ── Attach stream & start decode once "scanning" state mounts <video> ── */

  useEffect(() => {
    if (state.status !== "scanning") return;

    const video = videoRef.current;
    const stream = streamRef.current;
    if (!video || !stream) return;

    let cancelled = false;

    if (video.srcObject !== stream) {
      video.srcObject = stream;
    }

    const startPlayback = async () => {
      try {
        await video.play();
        if (!cancelled && mountedRef.current) {
          startScanLoop();
        }
      } catch (err) {
        if (cancelled) return;
        // Ignore AbortError caused by fast unmount or state transition.
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        if (mountedRef.current) {
          stopCamera();
          setState({
            status: "error",
            error: {
              code: "UNKNOWN",
              message: "Failed to start video playback. Please try again.",
            },
          });
        }
      }
    };

    void startPlayback();

    return () => {
      cancelled = true;
      if (rafRef.current) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = 0;
      }
    };
  }, [state.status, startScanLoop, stopCamera]);

  const handleVideoLoadedMetadata = useCallback(() => {
    const video = videoRef.current;
    if (video && video.paused) {
      void video.play().catch(() => {
        // Handled by the scanning effect if playback actually fails.
      });
    }
  }, []);

  /* ── Start camera ───────────────────────────────────────────────── */

  const startCamera = useCallback(async () => {
    stopCamera();
    setState({ status: "requesting_permission" });

    try {
      if (typeof navigator === "undefined" || !navigator.mediaDevices?.getUserMedia) {
        throw new Error("Camera API is unavailable in this browser context.");
      }

      // Prefer rear camera; fall back to default only for constraint errors.
      let stream: MediaStream;
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" } },
          audio: false,
        });
      } catch (err) {
        if (!shouldFallbackCameraConstraints(err)) {
          throw err;
        }
        stream = await navigator.mediaDevices.getUserMedia({
          video: true,
          audio: false,
        });
      }

      // If unmounted while awaiting permission, release tracks immediately.
      if (!mountedRef.current) {
        for (const track of stream.getTracks()) {
          track.stop();
        }
        return;
      }

      // Store stream in ref; the scanning useEffect attaches srcObject once
      // React commits the <video> element into the DOM.
      streamRef.current = stream;
      setState({ status: "scanning" });
    } catch (err) {
      stopCamera();
      if (mountedRef.current) {
        setState({ status: "error", error: classifyCameraError(err) });
      }
    }
  }, [stopCamera]);

  /* ── Reset / Stop / Retry handlers ──────────────────────────────── */

  const handleReset = useCallback(() => {
    stopCamera();
    setState({ status: "idle" });
  }, [stopCamera]);

  const handleStop = useCallback(() => {
    stopCamera();
    setState({ status: "idle" });
  }, [stopCamera]);

  const handleRetry = useCallback(() => {
    stopCamera();
    if (state.status === "error" && state.error.code === "API_ERROR") {
      if (state.rawText) {
        void analysePayload(state.rawText);
      } else {
        setState({ status: "idle" });
      }
      return;
    }
    void startCamera();
  }, [state, stopCamera, startCamera, analysePayload]);

  /* ── Render ─────────────────────────────────────────────────────── */

  return (
    <div className="dark min-h-screen bg-background text-foreground">
      {/* Top bar */}
      <header className="sticky top-0 z-50 border-b border-border/40 bg-background/80 backdrop-blur-lg">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3 sm:px-6 lg:px-8">
          <Link to="/" className="flex items-center gap-2.5 transition-opacity hover:opacity-80">
            <Shield className="h-7 w-7 text-emerald-400" />
            <span className="text-lg font-bold tracking-tight">PhishGuard AI</span>
          </Link>
          <Link
            to="/dashboard"
            className="inline-flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <ArrowLeft className="h-4 w-4" />
            Dashboard
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-4xl px-4 py-12 sm:px-6 sm:py-16 lg:px-8">
        {/* Title */}
        <div className="mb-10 text-center">
          <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-violet-500/20 bg-violet-500/10 px-4 py-1.5 text-sm font-medium text-violet-400">
            <QrCode className="h-4 w-4" />
            QR Code Scanner
          </div>
          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">
            Scan a QR Code Safely
          </h1>
          <p className="mt-3 text-muted-foreground">
            PhishGuard reads QR codes without ever opening, visiting, or
            executing their content.
          </p>
        </div>

        {/* Hidden canvas for jsQR frame extraction */}
        <canvas ref={canvasRef} className="hidden" />

        {/* ── Idle state ───────────────────────────────────────────── */}
        {state.status === "idle" && (
          <div className="rounded-2xl border border-border bg-card p-8 text-center shadow-lg">
            <div className="mx-auto mb-6 flex h-20 w-20 items-center justify-center rounded-full border-2 border-dashed border-violet-500/30 bg-violet-500/5">
              <QrCode className="h-10 w-10 text-violet-400" />
            </div>

            <h2 className="text-xl font-semibold">Ready to Scan</h2>
            <p className="mx-auto mt-3 max-w-md text-sm leading-relaxed text-muted-foreground">
              Point your camera at a QR code. PhishGuard will decode the content
              as <strong className="text-foreground">read-only text</strong> and
              run a phishing analysis — no links will be opened or executed.
            </p>

            <div className="mx-auto mt-4 max-w-sm rounded-lg border border-border bg-muted/40 p-3 text-xs text-muted-foreground">
              <div className="mb-1.5 flex items-center justify-center gap-2">
                <Eye className="h-3.5 w-3.5 text-violet-400" />
                <span className="font-medium text-foreground">Safe Read-Only Mode</span>
              </div>
              Decoded content is displayed as plain text only — URLs, links, and
              code are never opened or rendered as clickable elements.
            </div>

            <button
              type="button"
              onClick={() => void startCamera()}
              className="mt-6 inline-flex items-center gap-2 rounded-lg bg-violet-500 px-6 py-3 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-violet-600 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400"
            >
              <Camera className="h-4 w-4" />
              Enable Camera to Scan QR
            </button>

            <p className="mt-5 text-xs text-muted-foreground/60">
              Demo mode — scan a QR code containing{" "}
              <code className="rounded bg-muted px-1.5 py-0.5 text-emerald-400">
                https://www.wikipedia.org/wiki/Phishing
              </code>{" "}
              (safe),{" "}
              <code className="rounded bg-muted px-1.5 py-0.5 text-amber-400">
                https://bit.ly/3xFakeBank
              </code>{" "}
              (suspicious), or{" "}
              <code className="rounded bg-muted px-1.5 py-0.5 text-red-400">
                https://paypa1-secure-login.com/verify?session=abc123
              </code>{" "}
              (critical).
            </p>
          </div>
        )}

        {/* ── Requesting permission state ──────────────────────────── */}
        {state.status === "requesting_permission" && (
          <div className="rounded-2xl border border-border bg-card p-8 text-center shadow-lg">
            <div className="flex flex-col items-center gap-4 py-6">
              <div className="relative">
                <div className="h-16 w-16 rounded-full border-4 border-muted" />
                <div className="absolute inset-0 h-16 w-16 animate-spin rounded-full border-4 border-transparent border-t-violet-500" />
              </div>
              <p className="text-sm text-muted-foreground">
                Waiting for camera permission…
              </p>
              <p className="text-xs text-muted-foreground/60">
                Your browser should be showing a permission prompt. Please allow
                camera access to continue.
              </p>
            </div>
          </div>
        )}

        {/* ── Scanning (active viewfinder) ─────────────────────────── */}
        {state.status === "scanning" && (
          <div className="overflow-hidden rounded-2xl border border-border bg-card shadow-lg">
            {/* Sized video container — overflow-hidden clips the vignette inside */}
            <div className="relative aspect-video min-h-[280px] max-h-[480px] w-full overflow-hidden bg-zinc-950">
              <video
                ref={videoRef}
                onLoadedMetadata={handleVideoLoadedMetadata}
                className="absolute inset-0 block h-full w-full object-cover"
                autoPlay
                playsInline
                muted
              />

              {/* Scanning frame overlay — transparent & pointer-events-none */}
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-transparent">
                <div className="relative h-52 w-52 bg-transparent sm:h-60 sm:w-60">
                  <div
                    className="pointer-events-none absolute inset-0 rounded-lg bg-transparent"
                    style={{ boxShadow: "0 0 0 9999px rgba(0, 0, 0, 0.35)" }}
                  />
                  {/* Corner brackets */}
                  <div className="absolute top-0 left-0 h-6 w-6 rounded-tl-sm border-t-2 border-l-2 border-violet-400" />
                  <div className="absolute top-0 right-0 h-6 w-6 rounded-tr-sm border-t-2 border-r-2 border-violet-400" />
                  <div className="absolute bottom-0 left-0 h-6 w-6 rounded-bl-sm border-b-2 border-l-2 border-violet-400" />
                  <div className="absolute bottom-0 right-0 h-6 w-6 rounded-br-sm border-b-2 border-r-2 border-violet-400" />
                  {/* Animated scan line */}
                  <div className="absolute left-2 right-2 top-1/2 h-0.5 -translate-y-1/2 animate-pulse bg-gradient-to-r from-transparent via-violet-400 to-transparent" />
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between border-t border-border bg-card px-6 py-4">
              <p className="text-sm text-muted-foreground">
                Point camera at a QR code…
              </p>
              <button
                type="button"
                onClick={handleStop}
                className="inline-flex items-center gap-2 rounded-lg border border-border px-4 py-2 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <CameraOff className="h-4 w-4" />
                Stop Camera
              </button>
            </div>
          </div>
        )}

        {/* ── Analyzing (loading) ──────────────────────────────────── */}
        {state.status === "analyzing" && (
          <div className="space-y-6">
            <DecodedPayloadCard rawText={state.rawText} />

            <div className="flex flex-col items-center gap-4 py-12">
              <div className="relative">
                <div className="h-16 w-16 rounded-full border-4 border-muted" />
                <div className="absolute inset-0 h-16 w-16 animate-spin rounded-full border-4 border-transparent border-t-violet-500" />
              </div>
              <p className="text-sm text-muted-foreground">
                Analysing for phishing indicators…
              </p>
            </div>
          </div>
        )}

        {/* ── Error state ──────────────────────────────────────────── */}
        {state.status === "error" && (
          <div className="space-y-6">
            {state.rawText && <DecodedPayloadCard rawText={state.rawText} showNotice />}

            <div className="rounded-2xl border border-red-500/20 bg-red-500/5 p-8 text-center">
              {errorIcon(state.error.code)}
              <h3 className="mt-4 text-lg font-semibold">
                {ERROR_TITLES[state.error.code]}
              </h3>
              <p className="mx-auto mt-2 max-w-md text-sm text-muted-foreground">
                {state.error.message}
              </p>

              <div className="mt-5 flex items-center justify-center gap-3">
                <button
                  type="button"
                  onClick={handleRetry}
                  className="inline-flex items-center gap-2 rounded-lg border border-border px-5 py-2.5 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <RefreshCw className="h-4 w-4" />
                  Retry
                </button>
                <button
                  type="button"
                  onClick={handleReset}
                  className="inline-flex items-center gap-2 rounded-lg px-5 py-2.5 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  Back to Scanner
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ── Empty state (no data for input) ──────────────────────── */}
        {state.status === "empty" && (
          <div className="space-y-6">
            <DecodedPayloadCard rawText={state.rawText} showNotice />

            <div className="rounded-2xl border border-border bg-card p-8 text-center">
              <AlertTriangle className="mx-auto h-10 w-10 text-amber-400" />
              <h3 className="mt-4 text-lg font-semibold">No Data Available</h3>
              <p className="mt-2 text-sm text-muted-foreground">
                The decoded content is not in the demo dataset. Try scanning a
                QR code with one of the sample URLs listed on the start screen.
              </p>
              <p className="mt-1 text-xs text-muted-foreground/60">
                Live backend analysis will be available in the next milestone.
              </p>
              <button
                type="button"
                onClick={handleReset}
                className="mt-5 inline-flex items-center gap-2 rounded-lg border border-border px-5 py-2.5 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <QrCode className="h-4 w-4" />
                Scan Another QR Code
              </button>
            </div>
          </div>
        )}

        {/* ── Success state — Phishing DNA report ──────────────────── */}
        {state.status === "success" && (
          <div className="space-y-6">
            <DecodedPayloadCard rawText={state.rawText} showNotice />

            {/* Phishing DNA Report Card */}
            <div className="overflow-hidden rounded-2xl border border-border bg-card shadow-xl">
              {/* Report header */}
              <div
                className={`flex flex-wrap items-center justify-between gap-3 border-b border-border px-6 py-4 ${
                  state.report.riskLevel === "Safe" ? "bg-emerald-500/5" : "bg-red-500/5"
                }`}
              >
                <div className="flex items-center gap-3">
                  {state.report.riskLevel === "Safe" ? (
                    <ShieldCheck className="h-5 w-5 text-emerald-400" />
                  ) : (
                    <ShieldAlert className="h-5 w-5 text-red-400" />
                  )}
                  <span
                    className={`text-xs font-semibold uppercase tracking-widest ${riskTextClass(state.report.riskLevel)}`}
                  >
                    Phishing DNA Report
                  </span>
                </div>
                <span className="inline-flex items-center gap-1.5 rounded-md bg-violet-500/10 px-3 py-1 text-xs font-medium text-violet-400">
                  <QrCode className="h-3 w-3" />
                  QR Code Scan
                </span>
              </div>

              <div className="grid gap-0 divide-y divide-border md:grid-cols-7 md:divide-x md:divide-y-0">
                {/* Left column — score + level */}
                <div className="flex flex-col items-center justify-center gap-3 p-8 md:col-span-2">
                  <div className="relative flex h-28 w-28 items-center justify-center">
                    <svg className="h-28 w-28 -rotate-90" viewBox="0 0 120 120">
                      <circle cx="60" cy="60" r="52" fill="none" stroke="currentColor" strokeWidth="8" className="text-muted/30" />
                      <circle
                        cx="60"
                        cy="60"
                        r="52"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="8"
                        strokeDasharray={`${(state.report.riskScore / 100) * 2 * Math.PI * 52} ${2 * Math.PI * 52}`}
                        strokeLinecap="round"
                        className={riskRingClass(state.report.riskLevel)}
                      />
                    </svg>
                    <span className="absolute text-2xl font-bold">
                      {state.report.riskScore}
                      <span className="text-sm font-normal text-muted-foreground">/100</span>
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Gauge className="h-4 w-4" />
                    <span className={`text-sm font-semibold ${riskTextClass(state.report.riskLevel)}`}>
                      Risk Score
                    </span>
                  </div>

                  <div className={`mt-2 rounded-lg border px-4 py-2 text-center ${riskBadgeClasses(state.report.riskLevel)}`}>
                    <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                      Risk Level
                    </span>
                    <p className={`mt-0.5 text-lg font-bold ${riskTextClass(state.report.riskLevel)}`}>
                      {state.report.riskLevel}
                    </p>
                  </div>
                </div>

                {/* Right column — detail rows */}
                <div className="divide-y divide-border md:col-span-5">
                  {/* Classification */}
                  <ReportRow icon={<Tag className="h-4 w-4 text-amber-400" />} label="Classification">
                    <span
                      className={`inline-flex items-center rounded-md px-2.5 py-0.5 text-sm font-semibold ${
                        state.report.riskLevel === "Safe"
                          ? "bg-emerald-500/10 text-emerald-400"
                          : "bg-amber-500/10 text-amber-400"
                      }`}
                    >
                      {state.report.classification}
                    </span>
                  </ReportRow>

                  {/* Evidence */}
                  <ReportRow icon={<Search className="h-4 w-4 text-sky-400" />} label="Evidence">
                    <ul className="space-y-1.5 text-sm text-muted-foreground">
                      {state.report.evidence.map((e) => (
                        <li key={e} className="flex items-start gap-2">
                          <span className={`mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full ${dotClass(state.report.riskLevel)}`} />
                          {e}
                        </li>
                      ))}
                    </ul>
                  </ReportRow>

                  {/* Attack Strategy */}
                  <ReportRow icon={<Brain className="h-4 w-4 text-purple-400" />} label="Attack Strategy" sublabel="Inference">
                    <p className="text-sm leading-relaxed text-muted-foreground">{state.report.attackStrategy}</p>
                  </ReportRow>

                  {/* Recommendations */}
                  <ReportRow icon={<ClipboardCheck className="h-4 w-4 text-emerald-400" />} label="Recommendations">
                    <ul className="space-y-1.5 text-sm text-muted-foreground">
                      {state.report.recommendations.map((r) => (
                        <li key={r} className="flex items-start gap-2">
                          <span className="mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full bg-emerald-400" />
                          {r}
                        </li>
                      ))}
                    </ul>
                  </ReportRow>

                  {/* Limitations */}
                  <ReportRow icon={<AlertTriangle className="h-4 w-4 text-orange-400" />} label="Limitations">
                    <p className="text-sm leading-relaxed text-orange-300/80">{state.report.limitations}</p>
                  </ReportRow>
                </div>
              </div>
            </div>

            {/* Scan Another button */}
            <div className="text-center">
              <button
                type="button"
                onClick={handleReset}
                className="inline-flex items-center gap-2 rounded-lg border border-border px-5 py-2.5 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <QrCode className="h-4 w-4" />
                Scan Another QR Code
              </button>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

/* ── Helpers ───────────────────────────────────────────────────────── */

/**
 * Renders the decoded QR payload strictly as plain, non-clickable text.
 */
function DecodedPayloadCard({
  rawText,
  showNotice = false,
}: {
  rawText: string;
  showNotice?: boolean;
}) {
  return (
    <div className="rounded-2xl border border-border bg-card p-6 shadow-lg">
      <div className="mb-2 flex items-center gap-2">
        <QrCode className="h-4 w-4 text-violet-400" />
        <span className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
          Decoded QR Content
        </span>
      </div>
      <pre className="rounded-lg bg-muted/50 p-4 font-mono text-sm break-all whitespace-pre-wrap text-foreground select-all">
        {rawText}
      </pre>
      {showNotice && (
        <p className="mt-2 text-xs text-muted-foreground/60">
          Displayed as plain text only — not a clickable link.
        </p>
      )}
    </div>
  );
}

function ReportRow({
  icon,
  label,
  sublabel,
  children,
}: {
  icon: React.ReactNode;
  label: string;
  sublabel?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="px-6 py-5">
      <div className="mb-2 flex items-center gap-2">
        {icon}
        <h4 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
          {label}
          {sublabel && <span className="ml-1 font-normal italic">({sublabel})</span>}
        </h4>
      </div>
      {children}
    </div>
  );
}
