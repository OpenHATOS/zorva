// Regression checks for the Windows pages of the documentation.
// They keep the support limits, the pilot CA procedure and the recovery paths from changing without review.
// Run with: npm test (from the web folder).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const docsDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'content', 'docs');
const read = (rel) => readFileSync(join(docsDir, rel), 'utf8');

const NEW_PAGES = {
	'reference/windows-support-matrix.md': 'Windows support status and limits',
	'admin/windows-quick-start.md': 'Windows quick start for administrators',
	'admin/windows-pilot-ca.md': 'Trust a private HTTPS certificate for a pilot',
	'admin/windows-recovery.md': 'Recover, roll back and remove the Windows agent',
	'admin/windows-rollout.md': 'Windows pilot rollout, stop rules and rollback',
	'user/windows-quick-start.md': 'Windows quick start for device users',
};

const WINDOWS_PAGES = [...Object.keys(NEW_PAGES), 'admin/windows-installer.md', 'admin/windows-enrolment.md', 'admin/windows-fleet.md', 'admin/windows-firewall.md', 'admin/overview.md', 'user/overview.md'];

test('each new page has a title, a description and a sidebar order', () => {
	for (const [rel, title] of Object.entries(NEW_PAGES)) {
		const path = join(docsDir, rel);
		assert.ok(existsSync(path), `${rel} exists`);
		const text = read(rel);
		assert.match(text, /^---\n/, `${rel} starts with front matter`);
		assert.ok(text.includes(`title: ${title}`), `${rel} has the title "${title}"`);
		assert.match(text, /^description: .+$/m, `${rel} has a description`);
		assert.match(text, /^ {2}order: \d+$/m, `${rel} has a sidebar order`);
	}
});

test('the support page names the one tested Windows 11 build and keeps General availability on hold', () => {
	const text = read('reference/windows-support-matrix.md');
	assert.match(text, /26300\.9457/);
	assert.match(text, /General availability is on hold/);
	assert.match(text, /Windows 10 22H2[\s\S]*14 October 2025/);
	assert.match(text, /Not verified/);
});

test('the support page separates status checks from malware scanning', () => {
	const text = read('reference/windows-support-matrix.md');
	assert.match(text, /Status checks are not malware scanning/);
	for (const id of ['windows.firewall.enabled', 'windows.defender.realtime', 'windows.disk.protected', 'windows.update.restart']) {
		assert.ok(text.includes(`\`${id}\``), `support page lists ${id}`);
	}
	assert.match(text, /Zorva does not scan files/);
});

test('the support page states the data that the agent does not send on Windows', () => {
	const text = read('reference/windows-support-matrix.md');
	assert.match(text, /Telemetry capture is limited to Fedora and HatOS/);
	assert.match(text, /Recovery keys/);
});

test('no Windows page claims an Authenticode signature or a signed MSI', () => {
	for (const rel of WINDOWS_PAGES) {
		const text = read(rel);
		assert.doesNotMatch(text, /signed MSI/i, `${rel} does not call the MSI signed`);
		assert.doesNotMatch(text, /Authenticode[- ]signed/i, `${rel} does not claim an Authenticode-signed file`);
	}
	assert.match(read('admin/windows-installer.md'), /does not sign the files with an Authenticode certificate/);
});

test('the pilot CA page uses the service-specific variable and a protected PEM file', () => {
	const text = read('admin/windows-pilot-ca.md');
	assert.ok(text.includes('ZORVA_TLS_CA_PATH=$ca'));
	assert.ok(text.includes('@($old.Environment)'));
	assert.match(text, /HKLM:\\SYSTEM\\CurrentControlSet\\Services\\ZorvaAgent/);
	assert.match(text, /Do not set this value as a machine-wide environment variable/);
	assert.match(text, /does not import the CA into any Windows certificate store/);
	assert.match(text, /does not disable certificate checks|does not accept plain HTTP or disable certificate checks/);
});

test('the pilot CA page has no command that edits host trust', () => {
	const text = read('admin/windows-pilot-ca.md');
	for (const pattern of [/certutil\s+-addstore/i, /Import-Certificate/i, /Cert:\\LocalMachine/i, /\bcertmgr\b/i, /\bsetx\b/i, /\\Windows\\System32\\drivers\\etc\\hosts/i]) {
		assert.doesNotMatch(text, pattern, `pilot page does not contain ${pattern}`);
	}
});

test('the recovery page keeps the data folder and records the rollback result', () => {
	const text = read('admin/windows-recovery.md');
	assert.match(text, /Do not delete this folder during recovery/);
	assert.match(text, /`1603`/);
	assert.match(text, /firewall-trial recover/);
	assert.match(text, /Move a device to another manager/);
	assert.match(text, /not part of the recorded tests|not tested/);
});

test('the quick start shows the mixed-fleet preview with the platform exclusion reason', () => {
	const text = read('admin/windows-quick-start.md');
	assert.match(text, /`platform_mismatch`/);
	assert.match(text, /Preview baseline/);
	assert.match(text, /Save Pack Assignment/);
	assert.match(text, /Failed/);
	assert.match(text, /Unknown results stay unknown|Unknown results stay unknown\. They never count as a pass/);
});

test('the installer page names the tested build and states that Windows 10 and Enterprise are not verified', () => {
	const text = read('admin/windows-installer.md');
	assert.match(text, /Only Windows 11 Home and Pro, build 26300\.9457, are tested/);
	assert.match(text, /Windows 10 and Enterprise are not verified/);
});

test('the local policy example is valid JSON and uses report mode', () => {
	const example = read('admin/windows-quick-start.md').split('```json')[1].split('```')[0];
	assert.deepEqual(JSON.parse(example).checks, [{ check_id: 'windows.firewall.enabled', mode: 'report' }]);
});

test('each download has a verification command with a pinned workflow and tag', () => {
	const commands = read('admin/windows-installer.md').split('\n').filter(line => line.startsWith('gh attestation verify '));
	assert.equal(commands.length, 3);
	for (const line of commands) {
		assert.ok(line.includes('--signer-workflow OpenHATOS/zorva/.github/workflows/windows-release.yml'));
		assert.ok(line.includes('--source-ref refs/tags/windows-v<version> --deny-self-hosted-runners'));
	}
});

test('the recovery and enrollment guides describe a code without an assignment', () => {
	assert.match(read('admin/windows-quick-start.md'), /No default pack/);
	assert.match(read('admin/windows-recovery.md'), /without a default pack/);
});

test('the rollout page records the release decision as a prerelease that is not the latest release', () => {
	const text = read('admin/windows-rollout.md');
	assert.match(text, /^## Release decision$/m);
	assert.match(text, /windows-v0\.2\.0/);
	assert.match(text, /marked as a prerelease/);
	assert.match(text, /not marked as the latest release/);
	assert.match(text, /General availability[^\n]*On hold|General availability is on hold/);
});

test('the rollout page names the commit that the live tests used and says the release build is a later commit', () => {
	const text = read('admin/windows-rollout.md');
	assert.match(text, /9efabbd/);
	assert.match(text, /9c7961e/);
	assert.match(text, /[Rr]un the offline install check on its MSI/);
});

test('the rollout page lists the stop rules and the actions that follow them', () => {
	const text = read('admin/windows-rollout.md');
	assert.match(text, /^## Stop rules$/m);
	for (const rule of ['Loss of access', 'False pass', 'Duplicate identity', 'Duplicate result', 'Unexplained loss', 'Failed release file check', 'Firewall trial does not recover', 'Changed identity or policy']) {
		assert.ok(text.includes(`**${rule}.**`), `stop rule "${rule}" is listed`);
	}
	assert.match(text, /Unknown is never a pass/);
	assert.match(text, /96 reports, 512 KiB and 7 days/);
});

test('the rollout page documents the rollback and the missing earlier signed client', () => {
	const text = read('admin/windows-rollout.md');
	assert.match(text, /^## Rollback$/m);
	assert.match(text, /^## No earlier attested client$/m);
	assert.match(text, /did not run/);
	assert.match(text, /CI artifacts, not release files/);
	assert.match(text, /Do not delete `%ProgramData%\\Zorva`/);
	assert.match(text, /audit log/);
	assert.match(text, /downgrade and mixed-version tests/);
});

test('the rollout page keeps every open limit visible before general availability', () => {
	const text = read('admin/windows-rollout.md');
	assert.match(text, /^## Open limits before general availability$/m);
	for (const limit of ['Windows 10 22H2 and Enterprise', 'Sleep and standby', 'Mixed-version tests', 'Certificate renewal', 'fixture coverage only']) {
		assert.ok(text.includes(limit), `open limit "${limit}" is listed`);
	}
});

test('the rollout page points to the verification commands and the support page', () => {
	const text = read('admin/windows-rollout.md');
	assert.match(text, /\/zorva\/admin\/windows-installer\//);
	assert.match(text, /\/zorva\/reference\/windows-support-matrix\//);
	assert.match(text, /\/zorva\/admin\/windows-recovery\//);
});

test('the support page links to the rollout page and states the release decision', () => {
	const text = read('reference/windows-support-matrix.md');
	assert.match(text, /## Release decision/);
	assert.match(text, /\/zorva\/admin\/windows-rollout\//);
	assert.match(text, /General availability is on hold/);
	assert.match(text, /9efabbd/);
});

test('the installer page says the pilot build is a prerelease that is not the latest release', () => {
	const text = read('admin/windows-installer.md');
	assert.match(text, /prerelease/);
	assert.match(text, /not marked as the latest release/);
	assert.match(text, /\/zorva\/admin\/windows-rollout\//);
});

test('the recovery guide says no earlier attested client is published', () => {
	const text = read('admin/windows-recovery.md');
	assert.match(text, /No earlier attested Windows client is published/);
	assert.match(text, /Do not install a test MSI on a managed computer/);
});
