// flowwarden Policy VS Code Extension
// Provides: syntax highlighting (via tmLanguage), hover-docs, lint-on-save.
//
// Compatible with VS Code >= 1.80.  No npm dependencies beyond the VS Code
// API itself — the extension.js is pure CommonJS so it can be loaded by the
// extension host without a build step.

"use strict";

const vscode = require("vscode");
const cp = require("child_process");
const path = require("path");

// ---------------------------------------------------------------------------
// Hover documentation table
// Keywords and built-in functions → Markdown description shown on hover.
// ---------------------------------------------------------------------------

const HOVER_DOCS = {
  // ── flow-rule verbs ──────────────────────────────────────────────────────
  forbid: `**\`forbid\`** *(flow verb)*

Declares a forbidden dataflow.  If the labelled data reaches the specified
sink, flowwarden fires a \`FlowViolation\` and (by default) blocks the call.

\`\`\`fw
forbid label(pii) flow_to tool(send_email).
\`\`\``,

  allow: `**\`allow\`** *(flow verb)*

Explicitly permits a dataflow that would otherwise be forbidden by a
higher-priority rule.  Use with a \`where\` predicate to narrow the permission.

\`\`\`fw
allow label(pii) flow_to tool(summariser)
      where tool.zone == "internal".
\`\`\``,

  redact: `**\`redact\`** *(flow verb)*

Instead of blocking the flow, replaces the labelled bytes in the output with
\`[REDACTED]\` before the data reaches the sink.  The provenance graph still
records the redaction event.

\`\`\`fw
redact label(phi) flow_to sink(log_sink).
\`\`\``,

  // ── require rule ────────────────────────────────────────────────────────
  require: `**\`require\`** *(rule verb)*

Asserts a quality / integrity constraint that must hold at a sink.
Three forms are supported:

| Form | Meaning |
|------|---------|
| \`require provenance_coverage(0.9) at sink(S)\` | ≥ 90% of bytes must have known provenance |
| \`require attestation(signed=true) at sink(S)\` | output must carry a valid signed attestation |
| \`require EVENT before sink(S)\` | named event must have occurred earlier in the trace |

\`\`\`fw
require provenance_coverage(0.80) at sink(audit_export).
require attestation(signed=true)  at sink(compliance_submit).
\`\`\``,

  // ── config rule ─────────────────────────────────────────────────────────
  config: `**\`config\`** *(configuration directive)*

Sets a runtime configuration value, optionally scoped to a named task.

\`\`\`fw
config embedding_theta = 0.78.
config propagation_mode = "marker_then_embedding".
config embedding_theta = 0.85 for task("translate").
\`\`\`

Common keys:
- \`embedding_theta\` — cosine-similarity threshold for the embedding fallback (default 0.78)
- \`propagation_mode\` — \`"marker_only"\` | \`"embedding_only"\` | \`"marker_then_embedding"\``,

  // ── flow connectors ──────────────────────────────────────────────────────
  flow_to: `**\`flow_to\`** *(connector)*

Separates the label expression from the sink predicate in a flow rule.

\`\`\`fw
forbid label(secret) flow_to tool(send_email).
                     ^^^^^^^^
\`\`\``,

  where: `**\`where\`** *(clause keyword)*

Adds a boolean condition to a flow rule.  The rule fires only when the
condition is true at evaluation time.  Conditions can inspect \`label\`,
\`tool\`, and \`ctx\` attributes.

\`\`\`fw
forbid label(pii) flow_to tool(*) where tool.zone == "prod".
forbid label(pii) flow_to tool(*) where label.level == "confidential"
                                    and tool.tenant != "internal".
\`\`\`

**Precedence (low → high):** \`or\` < \`and\` < \`not\``,

  at: `**\`at\`** *(clause keyword)*

Specifies the sink for a \`require\` rule.

\`\`\`fw
require provenance_coverage(0.80) at sink(audit_export).
                                  ^^
\`\`\``,

  if: `**\`if\`** *(clause keyword)*

Adds a propagation guard to a flow rule.  The rule fires only when the
labelled data is confirmed to have propagated to the output (via the marker
sidechannel or the embedding fallback).

\`\`\`fw
allow label(pii) flow_to tool(export) if propagate(label=pii) to_output.
\`\`\``,

  propagate: `**\`propagate\`** *(guard function)*

Used inside an \`if\` clause.  Tests whether the named label propagated
through LLM rewrites to the current output span.

\`\`\`fw
allow label(pii) flow_to tool(export) if propagate(label=pii) to_output.
\`\`\`

Add \`to_output\` to require the label to be present in the final output
(as opposed to an intermediate span).`,

  to_output: `**\`to_output\`** *(propagate modifier)*

Restricts the propagation guard to the final output span only.

\`\`\`fw
if propagate(label=pii) to_output
\`\`\``,

  // ── label / sink constructors ────────────────────────────────────────────
  label: `**\`label(…)\`** *(label selector)*

Selects data labels.  Three forms:

| Form | Selects |
|------|---------|
| \`label(*)\` | every label |
| \`label(pii)\` | labels whose name is exactly \`pii\` |
| \`label(level=secret)\` | labels whose \`level\` attribute equals \`secret\` |

Multiple \`label(…)\` atoms can be combined with \`and\` / \`or\` / \`not\`.`,

  tool: `**\`tool(name)\`** *(sink selector)*

Selects a tool sink by name.  Use \`*\` as a wildcard prefix:
- \`tool(*)\` — any tool
- \`tool(send_*)\` — any tool whose name starts with \`send_\`
- \`tool(send_email)\` — exactly the \`send_email\` tool`,

  sink: `**\`sink(name)\`** *(sink selector)*

Generic sink selector (for use when the sink is not a tool or LLM call).

\`\`\`fw
require attestation(signed=true) at sink(audit_export).
\`\`\``,

  llm_call: `**\`llm_call(name)\`** *(sink selector)*

Selects an LLM call sink.  Use \`*\` as a wildcard.

\`\`\`fw
forbid label(secret) flow_to llm_call(*).
\`\`\``,

  // ── require sub-forms ───────────────────────────────────────────────────
  provenance_coverage: `**\`provenance_coverage(threshold)\`** *(require predicate)*

Requires that at least *threshold* fraction (0–1) of the output bytes at the
given sink have known provenance.  Fires a \`RequireFail\` if the coverage
falls below the threshold.

\`\`\`fw
require provenance_coverage(0.80) at sink(audit_export).
\`\`\``,

  attestation: `**\`attestation(signed=…)\`** *(require predicate)*

Requires a valid attestation at the given sink.  \`signed=true\` requires a
cryptographically signed attestation (Ed25519).

\`\`\`fw
require attestation(signed=true) at sink(compliance_submit).
\`\`\``,

  signed: `**\`signed\`** *(attestation attribute)*

Boolean attribute of the \`attestation(…)\` predicate.

\`\`\`fw
require attestation(signed=true) at sink(audit_export).
\`\`\``,

  before: `**\`before\`** *(temporal require)*

Requires that a named event (or sink) occurred before the current sink.

\`\`\`fw
require authority_check before sink(privileged_export).
\`\`\``,

  when: `**\`when\`** *(temporal require modifier)*

Adds a conditional to a \`before\` rule: the ordering requirement is only
checked when the named event was preceded by another event.

\`\`\`fw
require authority_check before sink(export) when identity_verified preceded.
\`\`\``,

  preceded: `**\`preceded\`** *(temporal require modifier)*

See \`when\`.`,

  for: `**\`for\`** *(config clause)*

Scopes a \`config\` directive to a named task.

\`\`\`fw
config embedding_theta = 0.85 for task("translate").
\`\`\``,

  task: `**\`task(name)\`** *(config scope)*

Names the task for which a \`config\` directive applies.

\`\`\`fw
config embedding_theta = 0.85 for task("translate").
\`\`\``,

  // ── boolean operators ───────────────────────────────────────────────────
  and: `**\`and\`** *(boolean operator)*

Logical AND with lower precedence than \`not\` and higher than \`or\`.
Used in both label expressions and \`where\` conditions.`,

  or: `**\`or\`** *(boolean operator)*

Logical OR with lowest precedence in both label expressions and \`where\`
conditions.`,

  not: `**\`not\`** *(boolean operator)*

Logical NOT (prefix).  Highest precedence among the three boolean operators.`,

  in: `**\`in\`** *(comparison operator)*

Tests membership in a list literal.  Can be negated with \`not in\`.

\`\`\`fw
forbid label(pii) flow_to tool(*) where tool.zone in ["prod", "staging"].
forbid label(pii) flow_to tool(*) where tool.zone not in ["internal"].
\`\`\``,

  // ── literals ─────────────────────────────────────────────────────────────
  true: `**\`true\`** *(boolean literal)*`,
  false: `**\`false\`** *(boolean literal)*`,
};

// ---------------------------------------------------------------------------
// Diagnostic collection — populated by lint-on-save
// ---------------------------------------------------------------------------

/** @type {vscode.DiagnosticCollection} */
let diagnosticCollection;

// ---------------------------------------------------------------------------
// Lint helper
// ---------------------------------------------------------------------------

/**
 * Run `flowwarden policy lint <filePath>` and populate `diagnosticCollection`.
 *
 * Output format emitted by `flowwarden policy lint --format vscode` is one
 * diagnostic per line:
 *
 *   <file>:<line>:<col>: <severity>: <message>
 *
 * where <severity> is one of `error`, `warning`, `info`, `hint`.
 *
 * If `--format vscode` is not supported by the installed CLI, the linter
 * falls back to a simple line:col prefix parser.
 *
 * @param {vscode.TextDocument} document
 */
function lintDocument(document) {
  if (document.languageId !== "flowwarden-policy") return;

  const config = vscode.workspace.getConfiguration("flowwardenPolicy");
  if (!config.get("lintOnSave", true)) return;

  const executable = config.get("executablePath", "flowwarden");
  const extraArgs = config.get("lintArgs", []);

  const filePath = document.uri.fsPath;
  const args = ["policy", "lint", "--format", "vscode", ...extraArgs, filePath];

  cp.execFile(executable, args, { timeout: 15000 }, (err, stdout, stderr) => {
    const diagnostics = [];

    // Parse structured `file:line:col: severity: message` output.
    const combined = stdout + stderr;
    const lineRe = /^[^\s:]+:(\d+):(\d+):\s*(error|warning|info|hint|note):\s*(.+)$/gim;
    let m;
    while ((m = lineRe.exec(combined)) !== null) {
      const lineNo = Math.max(0, parseInt(m[1], 10) - 1);
      const colNo = Math.max(0, parseInt(m[2], 10) - 1);
      const severityStr = m[3].toLowerCase();
      const message = m[4].trim();

      const severity =
        severityStr === "error"   ? vscode.DiagnosticSeverity.Error :
        severityStr === "warning" ? vscode.DiagnosticSeverity.Warning :
        severityStr === "info"    ? vscode.DiagnosticSeverity.Information :
                                    vscode.DiagnosticSeverity.Hint;

      const range = new vscode.Range(lineNo, colNo, lineNo, Number.MAX_SAFE_INTEGER);
      diagnostics.push(new vscode.Diagnostic(range, message, severity));
    }

    // If we got a non-zero exit and no structured diagnostics, surface a
    // single error showing the raw stderr so the user knows something broke.
    if (diagnostics.length === 0 && err && err.code !== 0) {
      const rawMsg = (stderr || stdout || err.message || "flowwarden policy lint failed").trim();
      // Check if this looks like a "command not found" situation
      if (err.code === "ENOENT") {
        diagnostics.push(new vscode.Diagnostic(
          new vscode.Range(0, 0, 0, 0),
          `flowwarden CLI not found at "${executable}". ` +
          `Install it with \`pip install flowwarden\` or set ` +
          `flowwardenPolicy.executablePath in settings.`,
          vscode.DiagnosticSeverity.Warning
        ));
      } else {
        diagnostics.push(new vscode.Diagnostic(
          new vscode.Range(0, 0, 0, 0),
          rawMsg,
          vscode.DiagnosticSeverity.Error
        ));
      }
    }

    diagnosticCollection.set(document.uri, diagnostics);
  });
}

// ---------------------------------------------------------------------------
// Hover provider
// ---------------------------------------------------------------------------

const hoverProvider = {
  /**
   * @param {vscode.TextDocument} document
   * @param {vscode.Position} position
   * @returns {vscode.Hover | undefined}
   */
  provideHover(document, position) {
    const range = document.getWordRangeAtPosition(
      position,
      // Matches identifiers including underscores and hyphens (e.g. flow_to, llm_call)
      /[A-Za-z_][A-Za-z0-9_-]*/
    );
    if (!range) return undefined;

    const word = document.getText(range).toLowerCase();
    const doc = HOVER_DOCS[word];
    if (!doc) return undefined;

    return new vscode.Hover(new vscode.MarkdownString(doc), range);
  },
};

// ---------------------------------------------------------------------------
// Extension activation / deactivation
// ---------------------------------------------------------------------------

/**
 * @param {vscode.ExtensionContext} context
 */
function activate(context) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection("flowwarden-policy");
  context.subscriptions.push(diagnosticCollection);

  // Register hover provider for .fw files.
  context.subscriptions.push(
    vscode.languages.registerHoverProvider(
      { language: "flowwarden-policy" },
      hoverProvider
    )
  );

  // Lint on save.
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(lintDocument)
  );

  // Also lint when a .fw file is opened (so diagnostics appear immediately).
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (doc.languageId === "flowwarden-policy") lintDocument(doc);
    })
  );

  // Lint all currently-open .fw editors on activation.
  vscode.workspace.textDocuments.forEach((doc) => {
    if (doc.languageId === "flowwarden-policy") lintDocument(doc);
  });
}

function deactivate() {
  if (diagnosticCollection) diagnosticCollection.dispose();
}

module.exports = { activate, deactivate };
