# Zorva documentation website

This folder contains the documentation website for users and
administrators of Zorva. The published site is
<https://openhatos.github.io/zorva/>. It is a static site made with
[Astro Starlight](https://starlight.astro.build).

## Folders

| Path | Contents |
|------|----------|
| `src/content/docs/start/` | Introduction and first steps |
| `src/content/docs/user/` | User guide |
| `src/content/docs/admin/` | Administrator guide |
| `src/content/docs/reference/` | Commands, configuration and policy settings |
| `public/` | Static files, for example the favicon |
| `astro.config.mjs` | Site configuration and sidebar |

The site is published with GitHub Pages under the base path `/zorva`. In
Markdown links to other pages of the site, start the path with `/zorva/`,
for example `[Administrator guide](/zorva/admin/overview/)`. The
workflow `.github/workflows/docs.yml` builds the site for each pull
request, and deploys it for each push to `main` that changes `web/`.

The sidebar shows the pages of each folder automatically. To set the
sequence of the pages, use `sidebar.order` in the front matter of each page.

## Commands

Run these commands in this folder.

| Command | Result |
|---------|--------|
| `npm ci` | Installs the dependencies from `package-lock.json` |
| `npm run dev` | Starts a local server at `http://localhost:4321` |
| `npm run build` | Builds the site into `dist/` |
| `npm run preview` | Shows the built site from `dist/` |
| `npm test` | Runs the tests of the Windows pages and the internal links of the source. Node built-in test runner, no extra packages |
| `npm run check:links` | Checks the internal links and anchors of the built site in `dist/`. Run after `npm run build`. Set `CHECK_EXTERNAL=1` to request external links too |

## License

- The documentation content in `src/content/` is licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See
  [LICENSE-CC-BY-4.0](LICENSE-CC-BY-4.0).
- All other files in this folder (site code and configuration) are
  licensed under the MIT license. See [LICENSE-MIT](LICENSE-MIT).
