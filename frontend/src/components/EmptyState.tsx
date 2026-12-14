"""AegisGate SOC Frontend - Empty state component."""

interface EmptyStateProps {
  title: string;
  description?: string;
  action?: {
    label: string;
    onClick: () => void;
  };
}

export function EmptyState({
  title,
  description,
  action,
}: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center py-20 text-slate-500">
      <div className="w-16 h-16 rounded-full bg-slate-800 flex items-center justify-center mb-4">
        <svg
          fill="none"
          stroke="currentColor"
          viewBox="0 0 24 24"
          className="w-8 h-8 text-slate-600 mx-auto"
        >
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
          />
        </svg>
      </div>
      <h3 className="text-lg font-medium text-slate-300">{title}</h3>
      {description && (
        <p className="mt-1 text-sm">{description}</p>
      )}
      {action && (
        <button
          key="action"
          onClick={action.onClick}
          className="mt-4 px-4 py-2 text-sm font-medium text-blue-400 bg-slate-800 border border-slate-700 rounded-md hover:bg-slate-700"
        >
          {action.label}
        </button>
      )}
    </div>
  );
}
