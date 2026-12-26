/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        rs: {
          bg: "rgb(var(--rs-bg) / <alpha-value>)",
          surface: "rgb(var(--rs-surface) / <alpha-value>)",
          elevated: "rgb(var(--rs-elevated) / <alpha-value>)",
          border: "rgb(var(--rs-border) / <alpha-value>)",
          accent: "rgb(var(--rs-accent) / <alpha-value>)",
          text: "rgb(var(--rs-text) / <alpha-value>)",
          muted: "rgb(var(--rs-muted) / <alpha-value>)",
          green: "#10b981",
          yellow: "#f59e0b",
          red: "#f43f5e",
        },
      },
    },
  },
  plugins: [],
};
