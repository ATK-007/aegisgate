"""AegisGate SOC Frontend - Auth layout for login/register pages."""

import { Outlet } from "react-router-dom";

export function AuthLayout() {
  return (
    <div className="flex h-screen bg-slate-950">
      <div className="flex-1 bg-slate-900 hidden lg:flex items-center justify-center p-8">
        <div className="max-w-md">
          <div className="flex items-center gap-2 mb-8">
            <span className="w-8 h-8 rounded bg-blue-500 flex items-center justify-center">
              <svg
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
                className="w-5 h-5 text-white"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2}
                  d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"
                />
              </svg>
            </span>
            <span className="font-bold text-xl tracking-tighter text-slate-100">
              AegisGate
            </span>
          </div>
          <p className="text-slate-400 text-sm mb-1">
            Intelligent API Security &amp; Adaptive Rate Limiting Platform
          </p>
        </div>
      </div>
      <div className="w-full lg:w-1/2 bg-slate-900 flex items-center justify-center p-8">
        <div className="max-w-md w-full">
          <Outlet />
        </div>
      </div>
    </div>
  );
}
