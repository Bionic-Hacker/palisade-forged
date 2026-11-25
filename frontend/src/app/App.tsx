import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "../components/Layout";
import { AuditLogsPage } from "../features/admin/AuditLogsPage";
import { AiSecurityPage } from "../features/ai/AiSecurityPage";
import { AnalysisPage } from "../features/ai/AnalysisPage";
import { SettingsPage } from "../features/admin/SettingsPage";
import { ApiSecurityPage } from "../features/api-security/ApiSecurityPage";
import { SbomPage } from "../features/appsec/SbomPage";
import { VulnerabilitiesPage } from "../features/appsec/VulnerabilitiesPage";
import { VulnerabilityDetailPage } from "../features/appsec/VulnerabilityDetailPage";
import { LoginPage } from "../features/auth/LoginPage";
import { SetupPage } from "../features/auth/SetupPage";
import { CompliancePage } from "../features/governance/CompliancePage";
import { ChangeDetailPage, ExceptionDetailPage } from "../features/governance/GovernanceDetailPages";
import { ThreatModelPage } from "../features/governance/ThreatModelPage";
import { ThreatModelingPage } from "../features/governance/ThreatModelingPage";
import { ApplicationsPage } from "../features/secops/ApplicationsPage";
import { AutomationPage } from "../features/secops/AutomationPage";
import { IncidentDetailPage } from "../features/secops/IncidentDetailPage";
import { IncidentsPage } from "../features/secops/IncidentsPage";
import { ThreatsPage } from "../features/secops/ThreatsPage";
import { WafPage } from "../features/secops/WafPage";
import { CertificatesPage } from "../features/secops/CertificatesPage";
import { IntegrationsPage } from "../features/integrations/IntegrationsPage";
import { Dashboard } from "../routes/Dashboard";
import { ModulePage } from "../routes/ModulePage";
import { NotFound } from "../routes/NotFound";
import { AuthProvider } from "./auth-context";
import { CapabilitiesProvider } from "./capabilities-context";
import { MODULES } from "./modules";
import { PublicOnly, RequireAuth } from "./RequireAuth";

/** Modules with a dedicated page; the rest show their capability status until built. */
const PAGES: Record<string, () => React.JSX.Element> = {
  "/settings": SettingsPage,
  "/audit-logs": AuditLogsPage,
  "/apis": ApiSecurityPage,
  "/threats": ThreatsPage,
  "/incidents": IncidentsPage,
  "/applications": ApplicationsPage,
  "/waf": WafPage,
  "/certificates": CertificatesPage,
  "/automation": AutomationPage,
  "/vulnerabilities": VulnerabilitiesPage,
  "/sbom": SbomPage,
  "/threat-modeling": ThreatModelingPage,
  "/compliance": CompliancePage,
  "/ai-security": AiSecurityPage,
  "/integrations": IntegrationsPage,
};

export function AppRoutes() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<PublicOnly><LoginPage /></PublicOnly>} />
        <Route path="/setup" element={<RequireAuth allowPending><SetupPage /></RequireAuth>} />
        <Route
          element={
            <RequireAuth>
              <CapabilitiesProvider>
                <Layout />
              </CapabilitiesProvider>
            </RequireAuth>
          }
        >
          <Route index element={<Dashboard />} />
          {MODULES.filter((m) => m.path !== "/").map((m) => {
            const Page = PAGES[m.path];
            return <Route key={m.path} path={m.path} element={Page ? <Page /> : <ModulePage module={m} />} />;
          })}
          <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
          <Route path="/vulnerabilities/:vulnerabilityId" element={<VulnerabilityDetailPage />} />
          <Route path="/threat-modeling/:modelId" element={<ThreatModelPage />} />
          <Route path="/compliance/exceptions/:exceptionId" element={<ExceptionDetailPage />} />
          <Route path="/compliance/changes/:changeId" element={<ChangeDetailPage />} />
          <Route path="/ai-security/analyses/:analysisId" element={<AnalysisPage />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </AuthProvider>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  );
}
