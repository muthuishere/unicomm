// Post-build link checker for dist/. Zero dependencies. Verifies every internal href/src (and #fragment) resolves to a file in dist/.
// External links are counted, not fetched. Exit 1 on any broken internal link.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const BASE = '/unicomm';
if (!existsSync(dist)) { console.error('no dist/: run npm run build first'); process.exit(1); }

const walk = (d) => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
const htmlFiles = walk(dist).filter((f) => f.endsWith('.html') && !f.endsWith('404.html')); // 404 links to itself
const idCache = new Map();
const ids = (file) => {
	if (!idCache.has(file)) idCache.set(file, new Set([...readFileSync(file, 'utf8').matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
	return idCache.get(file);
};
const resolveTarget = (path) => {
	const rel = path.slice(BASE.length).replace(/^\//, '');
	const candidates = [join(dist, rel), join(dist, rel, 'index.html'), join(dist, rel + '.html')];
	return candidates.find((c) => existsSync(c) && statSync(c).isFile());
};

let internal = 0, external = 0; const broken = [];
for (const f of htmlFiles) {
	const html = readFileSync(f, 'utf8');
	const page = '/' + f.slice(dist.length + 1).replace(/index\.html$/, '');
	for (const m of html.matchAll(/\s(?:href|src)="([^"]*)"/g)) {
		let u = m[1];
		if (!u || u.startsWith('mailto:') || u.startsWith('data:') || u.startsWith('javascript:')) continue;
		if (/^https?:\/\//.test(u)) {
			if (u.startsWith('https://muthuishere.github.io' + BASE)) u = u.slice('https://muthuishere.github.io'.length); else { external++; continue; }
		}
		internal++;
		const [pathPart, frag] = u.split('#');
		let path = pathPart;
		if (path === '') path = join(BASE, page).replace(/\\/g, '/'); // same-page anchor
		else if (!path.startsWith('/')) path = new URL(path, 'http://x' + BASE + page).pathname;
		if (!path.startsWith(BASE)) { broken.push(page + ' -> ' + u + ' (outside base ' + BASE + ')'); continue; }
		const target = resolveTarget(path);
		if (!target) { broken.push(page + ' -> ' + u + ' (missing file)'); continue; }
		if (frag && target.endsWith('.html') && !ids(target).has(frag)) broken.push(page + ' -> ' + u + ' (missing #' + frag + ')');
	}
}
console.log(`link check: ${htmlFiles.length} pages, ${internal} internal links, ${external} external links (not fetched), ${broken.length} broken`);
if (broken.length) { console.error([...new Set(broken)].join('\n')); process.exit(1); }
