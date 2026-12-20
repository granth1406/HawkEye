// Operator theme for HawkEye.
//
// Two layers:
//  1. Semantic tokens (ink / line / accent / verdict) used by new console UI.
//  2. The old palette names (slate, gray, zinc, neutral, cyan, blue) are
//     remapped onto the same tokens so screens that were not rewritten still
//     inherit the theme instead of staying slate/cyan.
//
// The same values are declared as CSS variables in src/index.css (:root),
// which is what custom CSS and the component classes there read.

/** @type {import('tailwindcss').Config} */

// Neutral console ramp, near-black to paper.
const ink = {
  950: '#0a0c0f',
  900: '#0e1116',
  850: '#11151b',
  800: '#141920',
  750: '#181e26',
  700: '#1b2129',
  600: '#242b35',
  500: '#333c48',
  400: '#5d6875',
  300: '#8b95a3',
  200: '#b9c1cc',
  100: '#dde2e9',
  50: '#f2f5f8',
}

// Single accent: mint green. Used for the primary action and live states.
const accent = {
  300: '#8bf0b4',
  400: '#5fe89a',
  500: '#3ddc84',
  600: '#2cbf6f',
  700: '#1f9459',
  800: '#166b41',
  900: '#0d2a1b',
}

// Verdict colours: malicious red, suspicious amber, safe green, unknown grey.
const verdict = {
  red: {
    100: '#ffe4e4',
    200: '#ffc9c9',
    300: '#ffa3a3',
    400: '#ff6b6b',
    500: '#e5484d',
    600: '#c22f36',
  },
  yellow: {
    100: '#fff3d6',
    200: '#ffe4b8',
    300: '#ffd08a',
    400: '#f5b544',
    500: '#e0a233',
    600: '#b57c1f',
  },
  green: {
    100: '#dcfce7',
    200: '#bbf7d0',
    300: '#86efac',
    400: '#4ade80',
    500: '#22c55e',
    600: '#17914a',
  },
}

export default {
  content: [
    "./index.html",
    "./src/**/*.{js,jsx}",
  ],
  theme: {
    extend: {
      colors: {
        ink,
        line: {
          DEFAULT: '#1b2129',
          soft: '#161b22',
          strong: '#28303b',
        },
        accent,
        // Old names resolve to the theme so untouched screens inherit it.
        slate: ink,
        gray: ink,
        zinc: ink,
        neutral: ink,
        stone: ink,
        cyan: accent,
        sky: accent,
        teal: accent,
        blue: accent,
        red: verdict.red,
        rose: verdict.red,
        yellow: verdict.yellow,
        amber: verdict.yellow,
        orange: verdict.yellow,
        green: verdict.green,
        emerald: verdict.green,
      },
      fontFamily: {
        sans: ['Inter', 'Segoe UI', 'system-ui', '-apple-system', 'Helvetica Neue', 'Arial', 'sans-serif'],
        mono: ['JetBrains Mono', 'SFMono-Regular', 'ui-monospace', 'Menlo', 'Consolas', 'Liberation Mono', 'monospace'],
      },
      borderRadius: {
        sm: '3px',
        md: '4px',
        lg: '5px',
        xl: '6px',
        '2xl': '8px',
        '3xl': '10px',
      },
      boxShadow: {
        panel: '0 1px 0 0 rgba(255,255,255,0.02) inset, 0 8px 24px -16px rgba(0,0,0,0.9)',
        accent: '0 0 0 1px rgba(61,220,132,0.35), 0 8px 24px -12px rgba(61,220,132,0.35)',
      },
    },
  },
  plugins: [],
}
