#!/usr/bin/env bash
# Build the docs site and publish dist/ to the gh-pages branch of origin (served at https://muthuishere.github.io/unicomm/).
# No GitHub Actions: this runs on your machine. Default is a dry run that only builds and shows what it would push.
#   scripts/docs-publish.sh            build + verify, then print the push plan (pushes nothing)
#   scripts/docs-publish.sh --push     build + verify + force-push dist/ to origin gh-pages
# One-time on GitHub: Settings > Pages > Deploy from a branch > gh-pages, folder / (root).
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root/docs-site"
npm ci --no-audit --no-fund 2>/dev/null || npm install --no-audit --no-fund
node scripts/check-samples.mjs
npm run build            # prebuild generates the ADR index; postbuild checks every internal link
touch dist/.nojekyll
remote="$(git -C "$root" remote get-url origin)"
if [ "${1:-}" != "--push" ]; then
  echo "dry run: built $(find dist -name '*.html' | wc -l | tr -d ' ') pages in docs-site/dist. Would force-push dist/ to $remote gh-pages. Re-run with --push to publish."
  exit 0
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp -R dist/. "$tmp/"
cd "$tmp"
git init -q -b gh-pages
git add -A
git -c user.name="docs-publish" -c user.email="docs-publish@localhost" commit -q -m "docs: publish site"
git push --force "$remote" gh-pages:gh-pages
echo "pushed gh-pages"
