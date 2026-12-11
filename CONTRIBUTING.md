# Contributing to ex-sbom

Again, thank you for your interest in contributing to ex-sbom! We appreciate your willingness to help us improve the project. Before you start contributing, please take a moment to read through our guidelines to ensure a smooth collaboration.

## Code of Conduct

We expect all contributors to adhere to our [Code of Conduct](CODE_OF_CONDUCT.md). This document outlines the standards of behavior we expect from everyone involved in the project. By participating in this project, you agree to abide by these guidelines.

## Getting Started

### Prerequisites

- Install [Go](https://golang.org/doc/install/source) (version 1.24 or later).
- Git installed on your machine.

### Development Setup

- Fork the repository on GitHub.
- Clone your forked repository to your local machine:
  ```bash
  git clone https://github.com/YOUR-USERNAME/ex-sbom.git
  cd ex-sbom
  ```
- Add the original repository as an upstream remote:
  ```bash
  git remote add upstream https://github.com/nics-tw/ex-sbom.git
    ```
- Install Go dependencies:
  ```bash
  go mod tidy
  ```
- Build the project:
  ```bash
  go build -o ex-sbom
  ```
- Or just run on local for testing:
  ```bash
  go run main.go
  ```

## Making Contributions

### Branching Strategy

Please use descriptive branch names that reflect the changes you're making:

- For feature implementation: `feature/your-feature-name`
- For bug fixes: `fix/issue-description`
- For documentation updates: `docs/update-description`
- For refactoring: `refactor/description`
- For anything you're not sure or not in the above categories: `chore/description`

### Commit Messages

Follow these guidelines for commit messages:

- Declare the type of change (e.g., `fix`, `feat`, `docs`, `refactor`, etc.).
- Add category of the util modified in the commit (e.g., `sbom`, `vuln`, `graph`, etc.).
- Clearly describe the changes made. (e.g., `fix the mapping logic from scanning result to defined struct, since the version of the osv-scanner has been updated`)
- We do not set any strict limit on the length of the commit message, but please keep it concise and informative.

### Pull Requests

When you're ready to submit your changes, please create a pull request (PR) against the `main` branch of the original repository. Kindly using the default PR template provided in the repository. This will help us understand the changes you've made and why they are necessary.

### Code Standards

We follow the Go code style guidelines. Please ensure your code adheres to these standards before submitting a PR. You can use `go fmt` to format your code automatically.

Styles are plain CSS in `static/css`, one file per feature (`site.css` holds the design tokens, base styles and shared controls), with no CSS framework or build step. `tests/js/css-rules.test.mjs` checks them together with the frontend tests: colours come only from the `--color-*` tokens in `site.css`, spacing uses the `--space-*` scale, every `var(--…)` is defined, every class used in the templates or scripts has a rule (and every rule is used), font sizes and line heights use the paired type-scale tokens `var(--text-*)` and `var(--line-*)` (four steps, defined once in `site.css`), and every stylesheet is linked. Raw spacing values, off-scale font sizes and line heights, and unstyled classes that are allowed are listed at the top of that test file with a reason; prefer moving a value onto the scale over adding an entry.

Scripts are native ES modules in `static/js`, with no framework or build step. `main.js` is the entry point: it imports the features, wires them together and starts the page. Each feature has its own folder under `static/js/features` (for example `topology`, `search` or `import-dialog`), and code that more than one feature needs and that knows nothing about any feature lives in `static/js/shared` (state, strings, API calls, formatting). Four rules keep the files independent: split by feature, not by technical layer, and never import from `features/` in `shared/`; every feature folder has one entry file named after the folder, which exports what others may use, and the rest of the folder is private; a feature uses another feature only through `import` of that entry file, never through globals or the other feature's DOM; and features change the shared `State` through functions and render from it. `tests/js/modules.test.mjs` checks the first two rules mechanically. `language.js` stays a classic script because the tutorial page loads it as well; modules reach it through `shared/language-switcher.js`.

### Testing

We encourage you to write tests for your code. If you're adding new features or fixing bugs, please include relevant tests to ensure the functionality works as expected.

Aside from unit tests, we also accept manual testing. Whiling applying manual test as the proof of your changes functioning as expected, please include the steps to reproduce the test in the PR description, image or video for the process and the result would be helpful.

While creating new unit tests or integration test, please remember to at correspondent build tag for the test file, so that it can be run with the `go test` command. For example, if you are creating a unit test for any package, kindly add the `//go:build unit` build tag at the top of the test file, and for integration tests (e.g. tests that open a real DuckDB instance) add the `//go:build integration` build tag instead. This will help us run the tests selectively based on the build tags.

Run unit tests with `go test -tags unit ./...` and integration tests with `go test -tags integration ./...` (or both at once with `go test -tags "unit integration" ./...`). Note that a bare `go test ./...` runs no tests at all, because every test file carries a build tag.

Frontend tests for the scripts and styles in `static` live in `tests/js` and need no dependencies: run them with `node --test "tests/js/*.test.mjs"` (Node.js 22+).

(Note that for your pilot run of the test, make sure you have add the build tag to your local config to ensure the test can be run as expected.)

### Documentation

If you are adding new features or making significant changes, please update the documentation accordingly. This includes updating the README file and any relevant API documentation.

### Review Process

Once you submit your PR, our team will review it. We may request changes or provide feedback. Please be responsive to comments and suggestions during the review process. The whole process may take a few days, so please be patient. We appreciate your understanding and cooperation.

## License

By contributing to this project, you agree that your contributions will be licensed under the [MIT License](LICENSE).

## Acknowledgments

We appreciate your interest in contributing to ex-sbom! Your contributions help us improve the project and make it more useful for everyone. If you have any questions or need assistance, feel free to reach out to the maintainers. Thanks in advance for your contributions!
