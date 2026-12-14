"""AegisGate SOC Frontend - App router with 14 pages and role-based guards."""

import { useState, type ReactNode } from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import { useAuth } from "@/hooks/useAuth";
import { MainLayout } from "@/layouts/MainLayout";
import { AuthLayout } from "@/layouts/AuthLayout";
import { AuthPage } from "@/pages/AuthPage";
import { DashboardOverview } from "@/pages/DashboardOverview";
import { TrafficLive } from "@/pages/TrafficLive";
import { Threats } from "@/pages/Threats";
import { Incidents } from "@/pages/Incidents";
import { Clients } from "@/pages/Clients";
import { ClientBlock } from "@/pages/ClientBlock";
import { ApiKeys } from "@/pages/ApiKeys";
import { Policies } from "@/pages/Policies";
import { Simulator } from "@/pages/Simulator";
import { AlgorithmLab } from "@/pages/AlgorithmLab";
import { Alerts } from "@/pages/Alerts";
import { AuditLogs } from "@/pages/AuditLogs";
import { Reports } from "@/pages/Reports";
import { HealthPage } from "@/pages/Health";

const ROLE_RANK: Record<string, number> = { readonly: 0, analyst: 1, admin: 2 };

// Require authentication wrapper
function RequireAuth({ element }: { element: ReactNode }) {
  const { user, loading, isAuthenticated } = useAuth();
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);

  if (!mounted || loading) return null;
  if (!isAuthenticated || !user) return <Navigate to="/auth" replace />;
  return <>{element}</>;
}

// Require analyst+ role wrapper
function RequireAnalyst({ element }: { element: ReactNode }) {
  const { user } = useAuth();
  if (!user) return <Navigate to="/auth" replace />;
  if ((ROLE_RANK[user.role] ?? 0) < ROLE_RANK["analyst"]) return <Navigate to="/" replace />;
  return <>{element}</>;
}

// Auth page redirect if already logged in
function AuthPageGuard() {
  const { user, loading } = useAuth();
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  if (!mounted || loading) return null;
  if (user) return <Navigate to="/" replace />;
  return <AuthPage />;
}

export default function App() {
  return (
    <Routes>
      {/* Auth (public) */}
      <Route path="/auth" element={<AuthLayout><AuthPageGuard /></AuthLayout>} />

      {/* Protected routes - all require auth and are inside MainLayout */}
      <Route element={<RequireAuth><MainLayout /></RequireAuth>}>
        <Route index element={<DashboardOverview />} />
        <Route path="traffic" element={<TrafficLive />} />
        <Route path="threats" element={<Threats />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="clients" element={<Clients />} />
        <Route path="clients/:id/block" element={<ClientBlock />} />
        <Route path="api-keys" element={<ApiKeys />} />
        <Route path="policies" element={<Policies />} />
        <Route path="simulator" element={<Simulator />} />
        <Route path="algorithm-lab" element={<AlgorithmLab />} />
        <Route path="alerts" element={<RequireAnalyst element={<Alerts />} />} />
        <Route path="audit-logs" element={<RequireAnalyst element={<AuditLogs />} />} />
        <Route path="reports" element={<RequireAnalyst element={<Reports />} />} />
        <Route path="health" element={<HealthPage />} />
      </Route>

      {/* Catch-all */}
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
