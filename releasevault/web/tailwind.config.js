import colors from 'tailwindcss/colors'
import plugin from 'tailwindcss/plugin'

// Colours of the C'RMM logo: cyan #38e1ff to blue #2f6bff, navy #16233f to #080d1a, lime #b6f23c
const brand = {
  50: '#f0fcff', 100: '#dffaff', 200: '#b3f3ff', 300: '#7cebff', 400: '#38e1ff', 500: '#2f9bff',
  600: '#2f6bff', 700: '#1f54d8', 800: '#1b45ad', 900: '#173a8a', 950: '#0b1b3d',
}
const lime = { ...colors.lime, 300: '#cdf77a', 400: '#b6f23c', 500: '#b6f23c' }
const navy = {
  50: '#f8fafc', 100: '#f1f5f9', 200: '#e2e8f0', 300: '#cbd5e1', 400: '#94a3b8', 500: '#7688a6',
  600: '#4e6185', 700: '#2f4169', 800: '#1d2c4d', 900: '#121d35', 950: '#080d1a',
}
const navyLight = {
  50: '#080d1a', 100: '#16233f', 200: '#1e2d4d', 300: '#334155', 400: '#526077', 500: '#64748b',
  600: '#94a3b8', 700: '#cbd5e1', 800: '#e2e8f0', 900: '#ffffff', 950: '#f5f9fc',
}

const scales = { brand, lime }
for (const n of ['emerald', 'red', 'orange', 'sky', 'cyan', 'violet']) scales[n] = colors[n]
// Amber as the dark step: orange-700 can hardly be told from red-700 ("changed" and "removed" in the diff)
scales.orange = { ...colors.orange, 700: colors.amber[700] }

// Light theme: text shades get dark, tinted backgrounds get pale, solid buttons (500, 600) stay
const FLIP = { 50: 950, 100: 900, 200: 800, 300: 700, 400: 600, 500: 500, 600: 600, 700: 300, 800: 200, 900: 100, 950: 50 }

const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(' ')
const dark = { '--c-white': '255 255 255' }
const light = { '--c-white': rgb('#080d1a') }
const themed = { white: 'rgb(var(--c-white) / <alpha-value>)', onaccent: '#ffffff' }

function add(name, darkScale, lightOf) {
  themed[name] = {}
  for (const step of Object.keys(FLIP)) {
    dark[`--c-${name}-${step}`] = rgb(darkScale[step])
    light[`--c-${name}-${step}`] = rgb(lightOf(step))
    themed[name][step] = `rgb(var(--c-${name}-${step}) / <alpha-value>)`
  }
}
add('slate', navy, (s) => navyLight[s])
for (const [name, scale] of Object.entries(scales)) add(name, scale, (s) => scale[FLIP[s]])

/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: { extend: { colors: themed } },
  plugins: [
    plugin(({ addBase }) =>
      addBase({
        ':root': { ...dark, 'color-scheme': 'dark' },
        ':root[data-theme="light"]': { ...light, 'color-scheme': 'light' },
      }),
    ),
  ],
}
