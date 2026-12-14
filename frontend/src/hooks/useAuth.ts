"""AegisGate SOC Frontend - Authentication React hook."""

import { useState, useCallback, useEffect } from "react";
import { authService } from "@/services/api";
import type { User, LoginRequest, RegisterRequest, TokenResponse } from "@/types/api";

export function useAuth() {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadUser = useCallback(async () => {
    try {
      const u = await authService.me();
      setUser(u);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadUser();
  }, [loadUser]);

  const login = async (data: LoginRequest): Promise<TokenResponse> => {
    setError(null);
    try {
      const token = await authService.login(data);
      setUser(token.user);
      return token;
    } catch (err: any) {
      setError(err.message ?? "Login failed");
      throw err;
    }
  };

  const register = async (data: RegisterRequest): Promise<TokenResponse> => {
    setError(null);
    try {
      const token = await authService.register(data);
      setUser(token.user);
      return token;
    } catch (err: any) {
      setError(err.message ?? "Registration failed");
      throw err;
    }
  };

  const logout = async () => {
    try {
      await authService.logout();
    } catch {
      // ignore logout errors
    }
    setUser(null);
  };

  return { user, loading, error, login, register, logout, isAuthenticated: !!user };
}
