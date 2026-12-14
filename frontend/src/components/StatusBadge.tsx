"""AegisGate SOC Frontend - Status badge component."""

interface StatusBadgeProps {
  status: string;
  size?: "sm" | "md";
}

const STATUS_STYLES: Record<string, string> = {
  low: "bg-green-500/10 text-green-400 border-green-500/20",
  medium: "bg-yellow-500/10 text-yellow-400 border-yellow-500/20",
  high: "bg-orange-500/10 text-orange-400 border-orange-500/20",
  critical: "bg-red-500/10 text-red-400 border-red-500/20",
  blocked: "bg-red-500/10 text-red-400 border-red-500/20",
  allowlisted: "bg-green-500/10 text-green-400 border-green-500/20",
  healthy: "bg-green-500/10 text-green-400 border-green-500/20",
  unhealthy: "bg-red-500/10 text-red-400 border-red-500/20",
  ready: "bg-green-500/10 text-green-400 border-green-500/20",
  not_ready: "bg-yellow-500/10 text-yellow-400 border-yellow-500/20",
};

export function StatusBadge({ status, size = "md" }: StatusBadgeProps) {
  const styleClass =
    STATUS_STYLES[status.toLowerCase()] ||
    "bg-slate-700 text-slate-300 border-slate-600/50";
  const sizeClass = size === "sm" ? "text-[10px] px-2 py-0.5" : "text-xs px-2.5 py-1";

  return (
    <span className={`inline-flex items-center rounded-full border ${styleClass} ${sizeClass}`}>
      {status.charAt(0).toUpperCase() + status.slice(1)}
    </span>
  );
}
