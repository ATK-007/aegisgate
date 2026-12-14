"""AegisGate SOC Frontend - Auth page: login and register forms."""

import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "@/hooks/useAuth";
import { authService } from "@/services/api";

interface FormMode {
  mode: "login" | "register";
}

export function AuthPage() {
  const [mode, setMode] = useState<FormMode["mode"]>("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgSlug, setOrgSlug] = useState("default-org");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const { login, register } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      if (mode === "login") {
        await login({ email, password });
      } else {
        await register({ email, full_name: fullName, password, organization_slug: orgSlug });
      }
      navigate("/");
    } catch (err: any) {
      setError(err.message ?? "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="bg-slate-900 rounded-xl border border-slate-800 p-6 shadow-lg">
      <div className="flex items-center justify-between mb-6">
        <h2 className="text-xl font-bold text-slate-100">
          {mode === "login" ? "Sign In" : "Create Account"}
        </h2>
        <button
          onClick={() => setMode(mode === "login" ? "register" : "login")}
          className="text-sm text-blue-400 hover:text-blue-300"
        >
          {mode === "login"
            ? "Don't have an account? Sign up"
            : "Already have an account? Sign in"}
        </button>
      </div>

      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/20 text-red-400 text-sm">
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-400 mb-1">
            Email address
          </label>
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
            placeholder="you@example.com"
          />
        </div>

        {mode === "register" && (
          <>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">
                Full name
              </label>
              <input
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
                placeholder="Alex Rivera"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">
                Organization slug
              </label>
              <input
                type="text"
                required
                value={orgSlug}
                onChange={(e) => setOrgSlug(e.target.value)}
                className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
                placeholder="default-org"
              />
            </div>
          </>
        )}

        <div>
          <label className="block text-xs font-medium text-slate-400 mb-1">
            Password
          </label>
          <input
            type="password"
            required
            minLength={10}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full px-3 py-2 bg-slate-800 border border-slate-700 rounded-md text-slate-100 focus:outline-none focus:border-blue-500"
            placeholder="••••••••••"
          />
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full py-3 px-4 bg-blue-600 hover:bg-blue-500 disabled:bg-slate-700 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium rounded-md transition-colors"
        >
          {loading ? "Processing..." : mode === "login" ? "Sign in" : "Create account"}
        </button>
      </form>

      <div className="mt-6 pt-6 border-t border-slate-800 text-xs text-slate-500 text-center">
        AegisGate API Security Gateway &nbsp;|&nbsp; Role-based access control
      </div>
    </div>
  );
}
