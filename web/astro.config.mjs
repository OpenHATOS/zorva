// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	// Published with GitHub Pages: https://openhatos.github.io/zorva/
	site: 'https://openhatos.github.io',
	base: '/zorva',
	integrations: [
		starlight({
			title: 'Zorva',
			description:
				'Open-source device management, endpoint protection and VPN for families, small businesses and nonprofits.',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/OpenHATOS/zorva' }],
			editLink: {
				baseUrl: 'https://github.com/OpenHATOS/zorva/edit/main/web/',
			},
			sidebar: [
				{
					label: 'Start here',
					items: [{ autogenerate: { directory: 'start' } }],
				},
				{
					label: 'User guide',
					items: [{ autogenerate: { directory: 'user' } }],
				},
				{
					label: 'Administrator guide',
					items: [{ autogenerate: { directory: 'admin' } }],
				},
				{
					label: 'Reference',
					items: [{ autogenerate: { directory: 'reference' } }],
				},
			],
		}),
	],
});
