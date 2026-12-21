# dof-gateway

## Pull requests

- Never make a PR unless the developer explicitly asks you to do so.
- Conventional commit titles, plain language: `fix(web): new threads no longer spike CPU`.
- Body: the problem in a sentence or two, then how you fixed it. End with the model and harness that did the work.
- UI changes need before/after images embedded in the PR body.
- Upload PR evidence to GitHub. Never commit PR-only screenshots or other PR-only assets into the repo.
- When babysitting: call `watch_pull_request` and end your turn. T3 Code wakes you on checks, comments, or conflicts. Do not poll or sleep. Verify each bot finding against the source, fix real ones, dismiss false positives with a written reason. Stay quiet when nothing is new. Stop when the bots are green on the latest commit.

## Releases

1. Ensure `make lint`, `make test`, and `node --test tests/release-notes.test.mjs` pass on `main`.
2. Push a `vX.Y.Z` tag on the target commit. The `Release` workflow verifies, builds `dof-gateway-vX.Y.Z-linux-amd64.tar.gz`, generates release notes, and publishes to GitHub Releases.
