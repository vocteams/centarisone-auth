# Contributing to centarisone-auth

The owner (`@nandahadymulya`) approves every change. Design questions go to
[voc-wiki, identity](https://github.com/vocteams/voc-wiki/blob/main/platform/tools/identity.md).

## Branches

Start from `develop` and name the branch `features/<short-kebab-name>`. Open your PR against
`develop`, not `main` — `main` only receives merges from `develop` itself. Branch model,
environments and tags: [branches](https://github.com/vocteams/voc-wiki/blob/main/knowledge/cicd/branches.md).
This repo has no deploy: `main` and tags just mean a version is ready to use, same as
`voc-libs`.

## Before a PR

Run the checks of each language you touched — see this repo's `CLAUDE.md` for the current
command, and `vocteams/voc-libs`'s `CONTRIBUTING.md` for the pattern once a module exists here.

## Commits and PR titles

- PR titles use Conventional Commits: `feat`, `fix`, `docs`, `ci`, `chore`. The squashed title
  becomes the changelog line.
- Scope: the library, for example `fix(pkce): ...`. A CI or repo-wide change has no scope.
