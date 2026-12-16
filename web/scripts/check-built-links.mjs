#!/usr/bin/env node
// Checks the links in the built site in dist/.
// Internal links (/zorva/...) must name a built page, and each anchor must name an id on that page.
// External links are listed. Set CHECK_EXTERNAL=1 to request each one, which needs network access.
// Run after npm run build, from the web folder: npm run check:links

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const webDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const distDir = join(webDir, 'dist');
const BASE = '/zorva/';

if (!existsSync(distDir)) {
	console.error('dist/ is missing. Run npm run build first.');
	process.exit(1);
}

function walk(dir) {
	const files = [];
	for (const name of readdirSync(dir)) {
		const path = join(dir, name);
		if (statSync(path).isDirectory()) files.push(...walk(path));
		else if (name.endsWith('.html')) files.push(path);
	}
	return files;
}

const pages = walk(distDir);
const idsByPage = new Map();
for (const page of pages) {
	const html = readFileSync(page, 'utf8');
	const ids = new Set([...html.matchAll(/\s(?:id|name)="([^"]+)"/g)].map((m) => m[1]));
	idsByPage.set(page, ids);
}

// Maps a built URL path to its HTML file.
function fileFor(pathname) {
	const rel = pathname.slice(BASE.length).replace(/\/$/, '');
	const candidates = rel === ''
		? [join(distDir, 'index.html')]
		: [join(distDir, rel, 'index.html'), join(distDir, rel)];
	return candidates.find((candidate) => existsSync(candidate) && statSync(candidate).isFile());
}

const internal = [];
const external = new Set();
const problems = [];

for (const page of pages) {
	const html = readFileSync(page, 'utf8');
	for (const match of html.matchAll(/href="([^"]+)"/g)) {
		const href = match[1].replace(/&amp;/g, '&');
		if (href.startsWith('http://') || href.startsWith('https://')) {
			external.add(href);
			continue;
		}
		if (!href.startsWith(BASE) && !href.startsWith('#')) continue;
		const [pathPart, anchor] = href.split('#');
		const target = href.startsWith('#') ? page : fileFor(pathPart.endsWith('/') || pathPart.includes('.') ? pathPart : `${pathPart}/`);
		internal.push({ page, href });
		if (!target) {
			problems.push(`${page}: ${href} names no built page`);
			continue;
		}
		if (anchor && !idsByPage.get(target)?.has(anchor)) {
			problems.push(`${page}: ${href} names no id "${anchor}" on that page`);
		}
	}
}

console.log(`Checked ${internal.length} internal links in ${pages.length} pages.`);
console.log(`Found ${external.size} distinct external links.`);

if (process.env.CHECK_EXTERNAL === '1') {
	for (const url of external) {
		try {
			const response = await fetch(url, { method: 'HEAD', redirect: 'follow', signal: AbortSignal.timeout(20000) });
			if (response.status >= 400) problems.push(`external ${url} returned ${response.status}`);
		} catch (error) {
			problems.push(`external ${url} could not be requested: ${error.message}`);
		}
	}
	console.log(`Requested ${external.size} external links.`);
}

if (problems.length > 0) {
	console.error(problems.join('\n'));
	process.exit(1);
}
console.log('All checked links resolve.');
