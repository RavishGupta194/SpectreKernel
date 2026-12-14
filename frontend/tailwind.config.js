/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: '#0a0d14',
          card: '#121824',
          border: '#1e293b',
          accent: '#00f0ff',
          alert: '#ff0055',
          success: '#00ff88',
          warning: '#ffb700'
        }
      }
    },
  },
  plugins: [],
}
