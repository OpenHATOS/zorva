# Guidance for agents: documentation website

Also read the [root AGENTS.md](../AGENTS.md). Its rules apply here too.

## Content

- This site is for users and administrators, not for developers. Design
  documents (PRDs, RFCs, ADRs) go in the wiki, not here.
- Write the pages in ASD-STE100 Simplified Technical English, as the root
  `AGENTS.md` describes for the wiki. Procedures: one instruction in each
  step, 20 words maximum. Descriptions: 25 words maximum.
- Put each page in the folder for its audience: `start/`, `user/`,
  `admin/` or `reference/`. Set `sidebar.order` in the front matter.
- The site uses the base path `/zorva`. Start each link to another page
  of the site with `/zorva/`, for example `/zorva/admin/overview/`.
- Use Starlight asides (`:::note`, `:::caution`, `:::danger`) for notes and
  safety information.
- Before you report a task as complete, run `npm run build` and make sure
  that it completes without errors.

## Development

When starting the dev server, use background mode:

```
astro dev --background
```

Manage the background server with `astro dev stop`, `astro dev status`, and `astro dev logs`.

## Documentation

Full documentation: https://docs.astro.build and https://starlight.astro.build

Consult these guides before working on related tasks:

- [Adding pages, dynamic routes, or middleware](https://docs.astro.build/en/guides/routing/)
- [Working with Astro components](https://docs.astro.build/en/basics/astro-components/)
- [Using React, Vue, Svelte, or other framework components](https://docs.astro.build/en/guides/framework-components/)
- [Adding or managing content](https://docs.astro.build/en/guides/content-collections/)
- [Adding styles or using Tailwind](https://docs.astro.build/en/guides/styling/)
- [Supporting multiple languages](https://docs.astro.build/en/guides/internationalization/)
