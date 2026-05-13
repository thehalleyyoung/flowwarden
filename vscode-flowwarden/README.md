# flowwarden Policy extension for Visual Studio Code

Syntax highlighting, hover-docs, and lint-on-save for the
[flowwarden](https://github.com/flowwarden/flowwarden) policy DSL (`.fw` files).

---

## Features

### Syntax highlighting

Every `.fw` file is highlighted with full token coverage:

| Token class | Colour role |
|-------------|-------------|
| `forbid`, `allow`, `redact` | control-flow keyword |
| `require`, `config` | rule-verb keyword |
| `flow_to`, `where`, `if`, `at`, `before` | operator keyword |
| `label(…)`, `tool(…)`, `sink(…)`, `llm_call(…)` | function-call |
| `and`, `or`, `not`, `in` | logical operator |
| `==`, `!=`, `<`, `<=`, `>`, `>=` | comparison operator |
| `true`, `false` | language constant |
| `"…"` | string literal |
| `0.78`, `-1` | numeric literal |
| `#…` | line comment |
| `tool.tenant`, `label.level` | property access |

### Hover documentation

Hover over any DSL keyword (e.g. `forbid`, `flow_to`, `propagate`,
`provenance_coverage`, …) to see its purpose, grammar, and worked examples
pulled directly from the [Policy DSL Reference](https://github.com/flowwarden/flowwarden/blob/main/docs/policy-dsl.md).

### Lint on save

Every time you save a `.fw` file, the extension runs

```
flowwarden policy lint <file>
```

and surfaces errors, warnings, and hints as inline VS Code diagnostics
(squiggles in the editor, entries in the Problems panel).  The linter flags:

- Syntax errors with caret positions
- Unused predicates and unreachable `allow` clauses
- Shadowed rules
- Label-name typos against the active taxonomy

---

## Requirements

- **flowwarden ≥ 0.1.0** installed in the active Python environment
  (`pip install flowwarden`).
- VS Code **1.80** or later.

---

## Extension settings

| Setting | Default | Description |
|---------|---------|-------------|
| `flowwardenPolicy.lintOnSave` | `true` | Run `flowwarden policy lint` on every save. |
| `flowwardenPolicy.executablePath` | `"flowwarden"` | Path to the `flowwarden` CLI. Override if it is not on `PATH`. |
| `flowwardenPolicy.lintArgs` | `[]` | Extra arguments appended to every lint invocation, e.g. `["--strict"]`. |

---

## Quick start

1. Install the extension from the VS Code Marketplace (or sideload the `.vsix`).
2. Open any `.fw` policy file — syntax highlighting is immediate.
3. Hover over a keyword to read inline documentation.
4. Save the file; problems appear in the editor and the Problems panel.

---

## Example policy file

```fw
# PII must not reach any email sink.
forbid label(pii) flow_to tool(send_email).

# Allow PII to internal summariser only.
allow label(pii) flow_to tool(summariser)
      where tool.zone == "internal".

# Require a signed attestation at the audit sink.
require attestation(signed=true) at sink(audit_export).

# Tune the embedding threshold for translation tasks.
config embedding_theta = 0.85 for task("translate").
```

---

## Contributing

Contributions are welcome!  The extension source lives under
[`vscode-flowwarden/`](https://github.com/flowwarden/flowwarden/tree/main/vscode-flowwarden)
in the main repository.

Please read the [contributing guide](https://github.com/flowwarden/flowwarden/blob/main/CONTRIBUTING.md)
before submitting a PR.

---

## License

Apache-2.0 — see [LICENSE](https://github.com/flowwarden/flowwarden/blob/main/LICENSE).
