"""AegisGate SOC Frontend - Main layout with sidebar navigation."""

import { useState } from "react";
import { Outlet, useNavigate } from "react-router-dom";
import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  FileText,
  Users,
  Key,
  Settings,
  LogOut,
  ShieldCheck,
  BarChart3,
  AlertCircle,
  ClipboardList,
  Play,
  Microscope,
} from "lucide-react";
import { useAuth } from "@/hooks/useAuth";

const NAV_ITEMS = [
  { name: "Overview", path: "/", icon: LayoutDashboard, role: "readonly" },
  { name: "Traffic", path: "/traffic", icon: Activity, role: "readonly" },
  { name: "Threats", path: "/threats", icon: ShieldAlert, role: "readonly" },
  { name: "Incidents", path: "/incidents", icon: AlertCircle, role: "readonly" },
  { name: "Clients", path: "/clients", icon: Users, role: "readonly" },
  { name: "API Keys", path: "/api-keys", icon: Key, role: "readonly" },
  { name: "Policies", path: "/policies", icon: ShieldCheck, role: "readonly" },
  { name: "Simulator", path: "/simulator", icon: Play, role: "readonly" },
  { name: "Algorithm Lab", path: "/algorithm-lab", icon: Microscope, role: "readonly" },
  { name: "Alerts", path: "/alerts", icon: ClipboardList, role: "analyst" },
  { name: "Audit Logs", path: "/audit-logs", icon: FileText, role: "analyst" },
  { name: "Reports", path: "/reports", icon: BarChart3, role: "analyst" },
  { name: "Health", path: "/health", icon: Settings, role: "readonly" },
];

const ROLE_RANK: Record<string, number> = { readonly: 0, analyst: 1, admin: 2 };

export function MainLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const navigate = useNavigate();

  const { user } = useAuth();
  const userRole = user?.role ?? "readonly";

  const visibleItems = NAV_ITEMS.filter(
    (item) => ROLE_RANK[item.role] <= ROLE_RANK[userRole]
  );

  return (
    <div className="flex h-screen bg-slate-950 text-slate-100 overflow-hidden">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-20 w-64 transform transition-transform duration-300 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        } lg:relative lg:translate-x-0`}
      >
        <div className="flex h-16 items-center justify-between px-4 bg-slate-900 border-b border-slate-800">
          <span className="font-bold text-lg tracking-tighter">AegisGate</span>
          <button
            onClick={() => setSidebarOpen(false)}
            className="lg:hidden p-1 rounded-md hover:bg-slate-800"
            aria-label="Close sidebar"
          >
            <span className="sr-only">Close sidebar</span>
            <div className="w-6 h-6">
              <svg
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
                className="w-full h-full"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2}
                  d="M6 18L18 6M6 6l12 12"
                />
              </svg>
            </div>
          </button>
        </div>
        <nav className="flex-1 px-2 py-4 space-y-1 overflow-y-auto">
          {visibleItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.path}
                onClick={() => {
                  navigate(item.path);
                  setSidebarOpen(false);
                }}
                className={`flex w-full items-center gap-3 px-3 py-2 text-sm font-medium rounded-md transition-colors ${
                  window.location.pathname === item.path
                    ? "bg-slate-800 text-blue-400"
                    : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                }`}
              >
                <Icon className="w-5 h-5" />
                {item.name}
              </button>
            );
          })}
        </nav>
        <div className="p-4 border-t border-slate-800">
          <button
            onClick={() => {
              navigate("/auth");
              setSidebarOpen(false);
            }}
            className="flex w-full items-center gap-3 px-3 py-2 text-sm font-medium text-slate-400 rounded-md hover:bg-slate-800 hover:text-slate-200"
          >
            <LogOut className="w-5 h-5" />
            Sign out
          </button>
        </div>
      </aside>

      {/* Mobile overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-10 bg-black/50 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Main content */}
      <div className="flex-1 flex flex-col lg:pl-64 overflow-hidden">
        <header className="h-16 border-b border-slate-800 flex items-center justify-between px-4 lg:px-6">
          <div className="flex items-center gap-2">
            <button
              onClick={() => setSidebarOpen((o) => !o)}
              className="lg:hidden p-1 rounded-md hover:bg-slate-800"
              aria-label="Open sidebar"
            >
              <div className="w-6 h-6">
                <svg
                  fill="none"
                  stroke="currentColor"
                  viewBox="0 0 24 24"
                  className="w-full h-full"
                >
                  <path
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    strokeWidth={2}
                    d="M4 6h16M4 12h16M4 18h16"
                  />
                </svg>
              </div>
            </button>
            <h1 className="text-sm font-semibold text-slate-300">
              {visibleItems.find((i) => window.location.pathname === i.path)?.name ??
                "AegisGate"}
            </h1>
          </div>
          <div className="flex items-center gap-4">
            <span className="hidden sm:block text-xs text-slate-500">
              {user?.email ?? "Guest"}
            </span>
            <span className="px-2 py-1 text-xs font-medium rounded-full bg-slate-800 text-slate-300 border border-slate-700">
              {user?.role ?? "readonly"}
            </span>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-4 lg:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
