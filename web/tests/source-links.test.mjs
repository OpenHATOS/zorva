// Checks every internal link in the documentation source.
// A link to a page of this site must name an existing page, and an anchor must name a heading on that page.
// Run with: npm test (from the web folder).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const webDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const docsDir = join(webDir, 'src', 'content', 'docs');
const BASE = '/zorva/';

function walk(dir) {
	const files = [];
	for (const name of readdirSync(dir)) {
		const path = join(dir, name);
		if (statSync(path).isDirectory()) files.push(...walk(path));
		else if (/\.(md|mdx)$/.test(name)) files.push(path);
	}
	return files;
}

// Starlight and GitHub heading slugs: lower case, no punctuation, spaces become hyphens.
function slugify(text) {
	return text
		.replace(/`/g, '')
		.trim()
		.toLowerCase()
		.replace(/[^a-z0-9 -]/g, '')
		.replace(/ /g, '-');
}

function headingsOf(file) {
	const text = readFileSync(file, 'utf8');
	const slugs = new Set();
	let code = false;
	for (const line of text.split('\n')) {
		if (line.startsWith('```')) code = !code;
		const match = !code && line.match(/^#{1,6}\s+(.+?)\s*$/);
		if (match) slugs.add(slugify(match[1]));
	}
	return slugs;
}

// Maps a site path such as /zorva/admin/windows-fleet/ to its source file.
function pageFor(pathname) {
	const rel = pathname.slice(BASE.length).replace(/\/$/, '');
	const candidates = rel === ''
		? [join(docsDir, 'index.mdx'), join(docsDir, 'index.md')]
		: [join(docsDir, `${rel}.md`), join(docsDir, `${rel}.mdx`), join(docsDir, rel, 'index.md'), join(docsDir, rel, 'index.mdx')];
	return candidates.find((candidate) => existsSync(candidate));
}

const LINK = /\]\((\/zorva\/[^)\s]*)\)|href="(\/zorva\/[^"]*)"/g;

const problems = [];
let checked = 0;
for (const file of walk(docsDir)) {
	const text = readFileSync(file, 'utf8');
	for (const match of text.matchAll(LINK)) {
		const link = match[1] ?? match[2];
		const [pathPart, anchor] = link.split('#');
		const pathname = pathPart.endsWith('/') || pathPart === BASE.slice(0, -1) ? pathPart : `${pathPart}/`;
		const target = pageFor(pathname);
		checked += 1;
		const where = `${relative(webDir, file)}: ${link}`;
		if (!target) {
			problems.push(`${where} names no page`);
			continue;
		}
		if (anchor && !headingsOf(target).has(anchor)) {
			problems.push(`${where} names no heading "${anchor}" on that page`);
		}
	}
}

test('every internal /zorva/ link names an existing page and heading', () => {
	assert.ok(checked > 0, 'the check found no internal links');
	assert.deepEqual(problems, []);
});
