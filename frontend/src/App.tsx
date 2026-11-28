import { BrowserRouter, Routes, Route } from "react-router-dom";
import { LandingPage } from "@/pages/LandingPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { UrlScannerPage } from "@/pages/UrlScannerPage";
import { QrScannerPage } from "@/pages/QrScannerPage";

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/scanner/url" element={<UrlScannerPage />} />
        <Route path="/scanner/qr" element={<QrScannerPage />} />
      </Routes>
    </BrowserRouter>
  );
}

export default App;
