# Changelog

All notable changes to the **flowwarden Policy** VS Code extension are
documented here.  The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [0.1.0] — 2026-05-12

### Added
- Syntax highlighting for all `.fw` policy DSL tokens via a TextMate grammar
  (`syntaxes/flowwarden-policy.tmLanguage.json`).
- Hover-docs for every DSL keyword and built-in function, with grammar
  snippets and worked examples.
- Lint-on-save: runs `flowwarden policy lint` on every `.fw` file save and
  surfaces results as VS Code diagnostics (squiggles + Problems panel entries).
- `flowwardenPolicy.lintOnSave`, `flowwardenPolicy.executablePath`, and
  `flowwardenPolicy.lintArgs` extension settings.
- Language configuration: line comments (`#`), bracket matching `()` and `[]`,
  auto-close pairs.
