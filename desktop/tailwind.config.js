/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        rs: {
          bg: "#070c16",
          surface: "#0e1729",
          elevated: "#15223b",
          border: "#1e2e4a",
          accent: "#38bdf8",
          green: "#22c55e",
          yellow: "#f59e0b",
          red: "#ef4444",
        },
      },
    },
  },
  plugins: [],
};
