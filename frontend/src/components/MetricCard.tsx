"""AegisGate SOC Frontend - Reusable metric card component."""

import type { ComponentType } from "react";

interface MetricCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  trend?: { value: string; positive: boolean };
  icon?: ComponentType<{ className?: string }>;
  color?: "blue" | "green" | "red" | "yellow" | "purple" | "orange";
}

const COLOR_CLASSES: Record<string, string> = {
  blue: "text-blue-400 border-blue-500/20 bg-blue-500/5",
  green: "text-green-400 border-green-500/20 bg-green-500/5",
  red: "text-red-400 border-red-500/20 bg-red-500/5",
  yellow: "text-yellow-400 border-yellow-500/20 bg-yellow-500/5",
  purple: "text-purple-400 border-purple-500/20 bg-purple-500/5",
  orange: "text-orange-400 border-orange-500/20 bg-orange-500/5",
};

export function MetricCard({
  title,
  value,
  subtitle,
  trend,
  icon: Icon,
  color = "blue",
}: MetricCardProps) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
      <div className="flex items-center justify-between mb-3">
        <div>
          <p className="text-xs font-medium text-slate-400">{title}</p>
          {subtitle && (
            <p className="text-xs text-slate-500">{subtitle}</p>
          )}
        </div>
        {Icon && <Icon className={`w-5 h-5 ${COLOR_CLASSES[color]}`} />}
      </div>
      <div className="text-2xl font-bold text-slate-100">{value}</div>
      {trend && (
        <div className="mt-2 flex items-center gap-1">
          <span
            className={`text-xs font-medium ${
              trend.positive ? "text-green-400" : "text-red-400"
            }`}
          >
            {trend.positive ? "▲" : "▼"} {trend.value}
          </span>
          <span className="text-xs text-slate-500">vs previous period</span>
        </div>
      )}
    </div>
  );
}
