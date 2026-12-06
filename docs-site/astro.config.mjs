// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// Same setup as the toolnexus docs (Starlight, Pagefind search, language tabs), without its plugins.
// Served at https://muthuishere.github.io/unicomm/ from the gh-pages branch (see scripts/docs-publish.sh).
const VERSION = '0.1.1';

export default defineConfig({
	vite: { define: { __UNICOMM_VERSION__: JSON.stringify(VERSION) } },
	site: 'https://muthuishere.github.io',
	base: '/unicomm',
	integrations: [
		starlight({
			title: 'UniComm',
			logo: { light: './src/assets/logo-light.svg', dark: './src/assets/logo-dark.svg' },
			favicon: '/favicon.svg',
			tableOfContents: false,
			description:
				'UniComm: a post-quantum TLS library (HTTPS, WSS, HTTP/3) with a per-endpoint policy. Rust core on rustls and aws-lc-rs, bindings for Go, TypeScript, Python, C# and Java. Prototype, not audited.',
			customCss: [
				'@fontsource-variable/source-sans-3',
				'@fontsource-variable/source-serif-4/opsz.css',
				'@fontsource-variable/jetbrains-mono',
				'./src/styles/theme.css',
			],
			expressiveCode: {
				themes: ['github-dark-default', 'github-light'],
				styleOverrides: {
					borderRadius: '2px',
					borderColor: 'var(--sl-color-hairline)',
					codeFontFamily: 'var(--sl-font-mono)',
					uiFontFamily: 'var(--sl-font)',
					codeFontSize: '0.875rem',
					codeBackground: ({ theme }) => (theme.type === 'dark' ? '#151c1a' : '#f4f6f5'),
					frames: {
						editorTabBarBackground: ({ theme }) => (theme.type === 'dark' ? '#121816' : '#fbfcfb'),
						editorActiveTabBackground: ({ theme }) => (theme.type === 'dark' ? '#151c1a' : '#f4f6f5'),
						terminalTitlebarBackground: ({ theme }) => (theme.type === 'dark' ? '#121816' : '#fbfcfb'),
						terminalBackground: ({ theme }) => (theme.type === 'dark' ? '#151c1a' : '#f4f6f5'),
						frameBoxShadowCssValue: 'none',
					},
				},
			},
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/muthuishere/unicomm' }],
			components: { Header: './src/components/Header.astro' },
			sidebar: [
				{ label: 'Live demo: muthuishere.website', link: 'https://muthuishere.website', attrs: { target: '_blank', rel: 'noopener', style: 'font-weight:600' } },
				{ label: 'Start here', items: [
					{ label: 'Home', slug: 'index' },
					{ label: 'Quick start', slug: 'quickstart' },
					{ label: 'Install and release assets', slug: 'install' },
				] },
				{ label: 'Concepts', items: [
					{ label: 'TLS policies', slug: 'policies' },
					{ label: 'Protocols', slug: 'protocols' },
					{ label: 'Security and limits', slug: 'security' },
				] },
				{ label: 'Use it', items: [
					{ label: 'API to API (serve / connect)', slug: 'api-to-api' },
					{ label: 'Validator (check)', slug: 'validator' },
					{ label: 'PQ crypto API', slug: 'pq-crypto' },
				] },
				{ label: 'Reference', items: [
					{ label: 'C ABI v2', slug: 'c-abi' },
					{ label: 'Bindings and errors', slug: 'bindings' },
					{ label: 'CLI', slug: 'cli' },
				] },
				{ label: 'Evidence', items: [
					{ label: 'Benchmarks', slug: 'benchmarks' },
					{ label: 'Interop matrix', slug: 'interop' },
					{ label: 'Architecture decisions', slug: 'adrs' },
				] },
			],
		}),
	],
});
