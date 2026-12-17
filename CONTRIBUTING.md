# Contributing to Pickforge

Thank you for your help. Pickforge accepts issues and pull requests from anyone. This guide applies to every Pickforge repository unless a repository has its own `CONTRIBUTING.md`.

## Report a bug or suggest a feature

Open an issue in the repository of the tool. Search the open issues first. Use the bug or feature form, and add the version, your OS, and the steps to reproduce.

Do not report security problems in a public issue. Follow the `SECURITY.md` file of the repository, or open a private security advisory from its Security tab.

## Send a pull request

1. Open or find an issue first for any change bigger than a small fix.
2. Fork the repository and create a branch from `main`.
3. Read the `README.md` and `AGENTS.md` of the repository. They list the setup, the test command, and the project rules.
4. Keep the change small and focused on one problem.
5. Run the tests, lint, and type checks of the repository before you push.
6. Open the pull request against `main`. Add `Closes #<issue>` to the description.

Use [Conventional Commits](https://www.conventionalcommits.org/) in English for commits and pull request titles, for example `fix: keep the window size after restart`.

## What happens next

A maintainer reviews each pull request. CI runs after a maintainer approves the first run for a new contributor. Every required check must pass before merge.

By contributing, you agree that your work is released under the license of the repository.
