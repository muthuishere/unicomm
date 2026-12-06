# UniComm docs site

Astro Starlight, same look and setup as the toolnexus docs (dark and light theme, left sidebar groups, Pagefind search, language tabs, version badge, GitHub link).
Served at <https://muthuishere.github.io/unicomm/> (`base: '/unicomm'`). Prototype docs: they say what was run and what was not.

## Work on it

```sh
cd docs-site
npm install
npm run dev        # http://localhost:4321/unicomm/
npm run build      # generates the ADR index, builds dist/, checks every internal link
node scripts/check-samples.mjs   # code-sample identifiers still exist in the source
```

Pages are in `src/content/docs/*.mdx`. `adrs.md` is generated from `docs/adr/` by `scripts/gen-adr.mjs` (git-ignored). Language tabs use
`<Tabs syncKey="lang">`, so one choice carries across pages. The version badge is `VERSION` in `astro.config.mjs`.
Search is Pagefind, built into `dist/pagefind/` by the build.

## Deploy (no GitHub Actions)

Pages is served from a branch, built locally:

1. `scripts/docs-publish.sh` builds, verifies and prints the plan (a dry run).
2. `scripts/docs-publish.sh --push` force-pushes `dist/` to the `gh-pages` branch of `origin`.
3. Once, in GitHub: Settings, Pages, "Deploy from a branch", branch `gh-pages`, folder `/ (root)`.

Pages has not been enabled and nothing has been pushed as part of writing this site.

## v0.1.1 pages

API to API (`serve`/`connect`), the validator (`check`) and the PQ crypto API describe v0.1.1 work. When this site was written that work was
uncommitted in sibling worktrees, so those pages are marked in-development. Update them when the code is merged.
