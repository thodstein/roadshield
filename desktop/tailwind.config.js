/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        rs: {
          bg: "#060b14",
          surface: "#0d1526",
          elevated: "#13203a",
          border: "#1f3254",
          accent: "#38bdf8",
          green: "#10b981",
          yellow: "#f59e0b",
          red: "#f43f5e",
        },
      },
    },
  },
  plugins: [],
};
