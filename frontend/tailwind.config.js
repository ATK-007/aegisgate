/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        slate: {
          900: "#0f172a",
          950: "#020617",
          800: "#1e293b",
          700: "#334155",
        },
        blue: {
          400: "#60a5fa",
          500: "#3b82f6",
          600: "#2563eb",
        },
        red: {
          400: "#f87171",
          500: "#ef4444",
          600: "#dc2626",
        },
        green: {
          400: "#4ade80",
          500: "#22c55e",
          600: "#16a34a",
        },
        yellow: {
          400: "#facc15",
          500: "#eab308",
        },
        purple: {
          400: "#a78bfa",
          500: "#8b5cf6",
        },
        orange: {
          400: "#fb923c",
          500: "#f97316",
        },
      },
    },
  },
  plugins: [],
}
