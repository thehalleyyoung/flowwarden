/**
 * Policy DSL — tokenizer + recursive-descent parser + evaluator.
 *
 * Grammar (v1) — matches flowwarden/policy.py exactly:
 *
 *   program        := { statement ('.' | EOL) } EOF
 *   statement      := flow_rule | require_rule | config_rule
 *   flow_rule      := ('forbid' | 'allow' | 'redact')
 *                     label_expr 'flow_to' sink_pred
 *                     [ 'where' condition ]
 *                     [ 'if' propagate_expr ]
 *   label_expr     := or_expr
 *   or_expr        := and_expr { 'or' and_expr }
 *   and_expr       := unary    { 'and' unary }
 *   unary          := 'not' unary | atom
 *   atom           := 'label' '(' (NAME | NAME '=' VALUE | '*') ')'
 *                   | '(' label_expr ')'
 *   sink_pred      := ('sink'|'tool'|'llm_call') '(' (NAME ['*'] | '*') ')'
 *   condition      := DOTTED_IDENT op rhs
 *   op             := '==' | '!=' | '<' | '<=' | '>' | '>='
 *                   | 'in' | 'not' 'in'
 *   rhs            := STRING | NUMBER | '[' STRING { ',' STRING } ']'
 *   propagate_expr := 'propagate' '(' 'label' '=' NAME ')' [ 'to_output' ]
 *   require_rule   := 'require' ('provenance_coverage' '(' NUMBER ')'
 *                               | 'attestation' '(' 'signed' '=' BOOL ')')
 *                     'at' sink_pred
 *                   | 'require' event_pred 'before' sink_pred
 *                               [ 'when' event_pred 'preceded' ]
 *   event_pred     := sink_pred | IDENT
 *   config_rule    := 'config' IDENT '=' (NUMBER | STRING)
 *                     [ 'for' 'task' '(' STRING ')' ]
 *
 * Public API: `parsePolicy(source)` → `Policy`,
 *             `Policy.evaluateFlow(labels, kind, name, ctx, markersPreserved)`
 */

import { LabelSet, Label } from "./labels.ts";

// ---------------------------------------------------------------------------
// Token types
// ---------------------------------------------------------------------------

const KEYWORDS = new Set([
  "forbid", "allow", "redact", "require", "config",
  "label", "sink", "tool", "llm_call",
  "flow_to", "where", "at", "for", "task",
  "and", "or", "not", "in", "if",
  "propagate", "to_output",
  "true", "false",
  "provenance_coverage", "attestation", "signed",
  "before", "when", "preceded",
]);

type TokenKind =
  | "KW_FORBID" | "KW_ALLOW" | "KW_REDACT" | "KW_REQUIRE" | "KW_CONFIG"
  | "KW_LABEL" | "KW_SINK" | "KW_TOOL" | "KW_LLM_CALL"
  | "KW_FLOW_TO" | "KW_WHERE" | "KW_AT" | "KW_FOR" | "KW_TASK"
  | "KW_AND" | "KW_OR" | "KW_NOT" | "KW_IN" | "KW_IF"
  | "KW_PROPAGATE" | "KW_TO_OUTPUT"
  | "KW_TRUE" | "KW_FALSE"
  | "KW_PROVENANCE_COVERAGE" | "KW_ATTESTATION" | "KW_SIGNED"
  | "KW_BEFORE" | "KW_WHEN" | "KW_PRECEDED"
  | "IDENT" | "STRING" | "NUMBER" | "STAR" | "DOT" | "COMMA"
  | "LPAREN" | "RPAREN" | "LBRACK" | "RBRACK"
  | "OP_EQ" | "OP_NE" | "OP_LE" | "OP_GE" | "OP_LT" | "OP_GT"
  | "EQUALS"
  | "EOF";

interface Token {
  kind: TokenKind;
  value: string;
  line: number;
  col: number;
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

export class PolicySyntaxError extends Error {
  readonly line: number;
  readonly col: number;
  readonly sourceLine: string;

  constructor(
    message: string,
    opts: { line: number; col: number; sourceLine?: string; expected?: string; got?: string },
  ) {
    const rendered = buildRendered(message, opts);
    super(rendered);
    this.name = "PolicySyntaxError";
    this.line = opts.line;
    this.col = opts.col;
    this.sourceLine = opts.sourceLine ?? "";
  }
}

function buildRendered(
  message: string,
  opts: { line: number; col: number; sourceLine?: string },
): string {
  let s = `line ${opts.line}:${opts.col}: ${message}`;
  if (opts.sourceLine) {
    const indent = "    ";
    const caret = " ".repeat(Math.max(0, opts.col - 1)) + "^";
    s += `\n${indent}${opts.sourceLine}\n${indent}${caret}`;
  }
  return s;
}

const TOKEN_RE = /(?:#[^\n]*)|(?:\n)|(?:[ \t\r]+)|(?:\.)|(?:,)|(?:\()|(?:\))|(?:\[)|(?:\])|(?:==)|(?:!=)|(?:<=)|(?:>=)|(?:<)|(?:>)|(?:=)|(?:\*)|(?:"[^"\n]*")|(?:-?\d+(?:\.\d+)?)|(?:[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*)/g;

function kindOf(raw: string): string {
  if (raw.startsWith("#")) return "COMMENT";
  if (raw === "\n") return "NEWLINE";
  if (/^[ \t\r]+$/.test(raw)) return "WS";
  if (raw === ".") return "DOT";
  if (raw === ",") return "COMMA";
  if (raw === "(") return "LPAREN";
  if (raw === ")") return "RPAREN";
  if (raw === "[") return "LBRACK";
  if (raw === "]") return "RBRACK";
  if (raw === "==") return "OP_EQ";
  if (raw === "!=") return "OP_NE";
  if (raw === "<=") return "OP_LE";
  if (raw === ">=") return "OP_GE";
  if (raw === "<") return "OP_LT";
  if (raw === ">") return "OP_GT";
  if (raw === "=") return "EQUALS";
  if (raw === "*") return "STAR";
  if (raw.startsWith('"')) return "STRING";
  if (/^-?\d/.test(raw)) return "NUMBER";
  return "IDENT";
}

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let line = 1;
  let lineStart = 0;
  TOKEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = TOKEN_RE.exec(source)) !== null) {
    const raw = m[0];
    const pos = m.index;
    const col = pos - lineStart + 1;
    const rawKind = kindOf(raw);
    if (rawKind === "NEWLINE") {
      line++;
      lineStart = pos + 1;
      continue;
    }
    if (rawKind === "WS" || rawKind === "COMMENT") continue;
    let kind: TokenKind;
    if (rawKind === "IDENT" && KEYWORDS.has(raw.toLowerCase())) {
      kind = ("KW_" + raw.toUpperCase()) as TokenKind;
    } else {
      kind = rawKind as TokenKind;
    }
    tokens.push({ kind, value: raw, line, col });
  }
  const lastLine = source.split("\n").length;
  const lastCol = source.length - source.lastIndexOf("\n");
  tokens.push({ kind: "EOF", value: "", line: lastLine, col: lastCol });
  return tokens;
}

// ---------------------------------------------------------------------------
// AST: label expressions
// ---------------------------------------------------------------------------

export interface LabelExprBase {
  readonly op: string;
  matches(labels: LabelSet): boolean;
  toDict(): Record<string, unknown>;
}

export class AtomLabel implements LabelExprBase {
  readonly op = "atom";
  readonly name: string;
  readonly attrs: Readonly<Record<string, string>>;
  constructor(name: string, attrs: Readonly<Record<string, string>> = {}) {
    this.name = name;
    this.attrs = attrs;
  }

  matches(labels: LabelSet): boolean {
    for (const label of labels) {
      if (this.name !== "*" && label.name !== this.name) continue;
      const own = new Map(label.attrs);
      if (Object.entries(this.attrs).every(([k, v]) => own.get(k) === v)) return true;
    }
    return false;
  }

  toDict(): Record<string, unknown> {
    return { op: "atom", name: this.name, attrs: { ...this.attrs } };
  }

  toString(): string {
    const pairs = Object.entries(this.attrs);
    if (pairs.length > 0) return `label(${pairs.map(([k, v]) => `${k}=${v}`).join(",")})`;
    return `label(${this.name})`;
  }
}

export class NotExpr implements LabelExprBase {
  readonly op = "not";
  readonly expr: LabelExprBase;
  constructor(expr: LabelExprBase) { this.expr = expr; }

  matches(labels: LabelSet): boolean {
    return !this.expr.matches(labels);
  }

  toDict(): Record<string, unknown> {
    return { op: "not", expr: this.expr.toDict() };
  }

  toString(): string {
    return `not ${this.expr}`;
  }
}

export class AndExpr implements LabelExprBase {
  readonly op = "and";
  readonly lhs: LabelExprBase;
  readonly rhs: LabelExprBase;
  constructor(lhs: LabelExprBase, rhs: LabelExprBase) {
    this.lhs = lhs;
    this.rhs = rhs;
  }

  matches(labels: LabelSet): boolean {
    return this.lhs.matches(labels) && this.rhs.matches(labels);
  }

  toDict(): Record<string, unknown> {
    return { op: "and", lhs: this.lhs.toDict(), rhs: this.rhs.toDict() };
  }

  toString(): string {
    return `${this.lhs} and ${this.rhs}`;
  }
}

export class OrExpr implements LabelExprBase {
  readonly op = "or";
  readonly lhs: LabelExprBase;
  readonly rhs: LabelExprBase;
  constructor(lhs: LabelExprBase, rhs: LabelExprBase) {
    this.lhs = lhs;
    this.rhs = rhs;
  }

  matches(labels: LabelSet): boolean {
    return this.lhs.matches(labels) || this.rhs.matches(labels);
  }

  toDict(): Record<string, unknown> {
    return { op: "or", lhs: this.lhs.toDict(), rhs: this.rhs.toDict() };
  }

  toString(): string {
    return `${this.lhs} or ${this.rhs}`;
  }
}

export type LabelExpr = AtomLabel | NotExpr | AndExpr | OrExpr;

function labelExprFromDict(d: Record<string, unknown>): LabelExpr {
  switch (d.op) {
    case "atom": return new AtomLabel(d.name as string, d.attrs as Record<string, string> ?? {});
    case "not": return new NotExpr(labelExprFromDict(d.expr as Record<string, unknown>));
    case "and": return new AndExpr(
      labelExprFromDict(d.lhs as Record<string, unknown>),
      labelExprFromDict(d.rhs as Record<string, unknown>),
    );
    case "or": return new OrExpr(
      labelExprFromDict(d.lhs as Record<string, unknown>),
      labelExprFromDict(d.rhs as Record<string, unknown>),
    );
    default: throw new Error(`unknown LabelExpr op ${JSON.stringify(d.op)}`);
  }
}

// ---------------------------------------------------------------------------
// AST: sinks, conditions, propagate, rules, config
// ---------------------------------------------------------------------------

export class SinkPredicate {
  readonly kind: string;
  readonly pattern: string;
  constructor(kind: string, pattern: string) {
    this.kind = kind;
    this.pattern = pattern;
  }

  matches(opts: { kind: string; name: string }): boolean {
    if (this.kind !== opts.kind) return false;
    return fnmatch(opts.name, this.pattern);
  }

  toDict(): Record<string, unknown> {
    return { kind: this.kind, pattern: this.pattern };
  }

  toString(): string {
    return `${this.kind}(${this.pattern})`;
  }
}

function fnmatch(name: string, pattern: string): boolean {
  if (pattern === "*") return true;
  if (pattern.endsWith("*")) {
    return name.startsWith(pattern.slice(0, -1));
  }
  return name === pattern;
}

function resolveDotted(ctx: Record<string, unknown>, path: string): unknown {
  let cur: unknown = ctx;
  for (const part of path.split(".")) {
    if (cur !== null && typeof cur === "object") {
      cur = (cur as Record<string, unknown>)[part] ?? null;
    } else {
      return null;
    }
  }
  return cur;
}

export class Condition {
  readonly field: string;
  readonly op: string;
  readonly value: unknown;
  constructor(field: string, op: string, value: unknown) {
    this.field = field;
    this.op = op;
    this.value = value;
  }

  evaluate(ctx: Record<string, unknown>): boolean {
    const actual = resolveDotted(ctx, this.field);
    switch (this.op) {
      case "==": return actual === this.value;
      case "!=": return actual !== this.value;
      case "in": return Array.isArray(this.value) && this.value.includes(actual);
      case "not in": return Array.isArray(this.value) && !this.value.includes(actual);
      case "<":
      case "<=":
      case ">":
      case ">=": {
        const a = typeof actual === "number" ? actual : parseFloat(String(actual));
        const b = typeof this.value === "number" ? this.value : parseFloat(String(this.value));
        if (isNaN(a) || isNaN(b)) return false;
        if (this.op === "<") return a < b;
        if (this.op === "<=") return a <= b;
        if (this.op === ">") return a > b;
        return a >= b;
      }
      default: return false;
    }
  }

  toDict(): Record<string, unknown> {
    return { field: this.field, op: this.op, value: this.value };
  }
}

export class PropagateExpr {
  readonly labelName: string;
  readonly toOutput: boolean;
  constructor(labelName: string, toOutput: boolean = false) {
    this.labelName = labelName;
    this.toOutput = toOutput;
  }

  toDict(): Record<string, unknown> {
    return { label_name: this.labelName, to_output: this.toOutput };
  }

  toString(): string {
    const s = `propagate(label=${this.labelName})`;
    return this.toOutput ? `${s} to_output` : s;
  }
}

export const Decision = {
  ALLOW: "allow",
  FORBID: "forbid",
  REDACT: "redact",
  REQUIRE_OK: "require_ok",
  REQUIRE_FAIL: "require_fail",
} as const;
export type Decision = (typeof Decision)[keyof typeof Decision];

export interface Rule {
  kind: "forbid" | "allow" | "redact" | "require";
  label: LabelExpr | null;
  sink: SinkPredicate;
  condition: Condition | null;
  propagate: PropagateExpr | null;
  requirement: string | null;
  requirementArg: number | boolean | null;
  raw: string;
  line: number;
}

function ruleToDict(r: Rule): Record<string, unknown> {
  const out: Record<string, unknown> = {
    kind: r.kind,
    sink: r.sink.toDict(),
    raw: r.raw,
    line: r.line,
  };
  if (r.label) out.label = r.label.toDict();
  if (r.condition) out.condition = r.condition.toDict();
  if (r.propagate) out.propagate = r.propagate.toDict();
  if (r.requirement) {
    out.requirement = r.requirement;
    out.requirement_arg = r.requirementArg;
  }
  return out;
}

function ruleFromDict(d: Record<string, unknown>): Rule {
  const sink = new SinkPredicate(
    (d.sink as Record<string, string>).kind,
    (d.sink as Record<string, string>).pattern,
  );
  const label = d.label ? labelExprFromDict(d.label as Record<string, unknown>) : null;
  let condition: Condition | null = null;
  if (d.condition) {
    const cd = d.condition as Record<string, unknown>;
    condition = new Condition(cd.field as string, cd.op as string, cd.value);
  }
  let propagate: PropagateExpr | null = null;
  if (d.propagate) {
    const pd = d.propagate as Record<string, unknown>;
    propagate = new PropagateExpr(pd.label_name as string, Boolean(pd.to_output));
  }
  return {
    kind: d.kind as Rule["kind"],
    label,
    sink,
    condition,
    propagate,
    requirement: (d.requirement as string | null) ?? null,
    requirementArg: (d.requirement_arg as number | boolean | null) ?? null,
    raw: (d.raw as string) ?? "",
    line: (d.line as number) ?? 0,
  };
}

export class EventPredicate {
  readonly kind: string;
  readonly pattern: string;
  constructor(kind: string, pattern: string) {
    this.kind = kind;
    this.pattern = pattern;
  }

  matchesEvent(ev: Record<string, unknown>): boolean {
    if (ev.kind !== this.kind) return false;
    return fnmatch(String(ev.name ?? ""), this.pattern);
  }

  toDict(): Record<string, unknown> {
    return { kind: this.kind, pattern: this.pattern };
  }

  toString(): string {
    if (this.kind === "event") return this.pattern;
    return `${this.kind}(${this.pattern})`;
  }
}

export interface TemporalRule {
  requiredEvent: EventPredicate;
  sink: SinkPredicate;
  whenPreceded: EventPredicate | null;
  raw: string;
  line: number;
}

export class ConfigEntry {
  readonly key: string;
  readonly value: unknown;
  readonly task: string | null;
  constructor(key: string, value: unknown, task: string | null = null) {
    this.key = key;
    this.value = value;
    this.task = task;
  }

  toDict(): Record<string, unknown> {
    return { key: this.key, value: this.value, task: this.task };
  }
}

export class Policy {
  rules: Rule[];
  config: ConfigEntry[];
  temporalRules: TemporalRule[];
  source: string;
  version: string;

  constructor(opts: {
    rules?: Rule[];
    config?: ConfigEntry[];
    temporalRules?: TemporalRule[];
    source?: string;
    version?: string;
  } = {}) {
    this.rules = opts.rules ?? [];
    this.config = opts.config ?? [];
    this.temporalRules = opts.temporalRules ?? [];
    this.source = opts.source ?? "";
    this.version = opts.version ?? "v1";
  }

  getConfig(key: string, task: string | null = null, defaultValue: unknown = null): unknown {
    let match: ConfigEntry | null = null;
    for (const entry of this.config) {
      if (entry.key !== key) continue;
      if (entry.task === null || entry.task === task) match = entry;
    }
    return match !== null ? match.value : defaultValue;
  }

  evaluateFlow(
    labels: LabelSet,
    opts: {
      kind: string;
      name: string;
      ctx?: Record<string, unknown>;
      markersPreserved?: Iterable<string>;
    },
  ): Array<[Rule, Decision]> {
    const ctx = opts.ctx ?? {};
    const preserved = new Set(opts.markersPreserved ?? []);
    const decisions: Array<[Rule, Decision]> = [];
    for (const rule of this.rules) {
      if (rule.kind !== "forbid" && rule.kind !== "allow" && rule.kind !== "redact") continue;
      if (rule.label === null) continue;
      if (!rule.sink.matches({ kind: opts.kind, name: opts.name })) continue;
      if (!rule.label.matches(labels)) continue;
      if (rule.condition !== null && !rule.condition.evaluate(ctx)) continue;
      if (rule.propagate !== null && !preserved.has(rule.propagate.labelName)) continue;
      const d: Decision =
        rule.kind === "forbid" ? Decision.FORBID :
        rule.kind === "allow" ? Decision.ALLOW :
        Decision.REDACT;
      decisions.push([rule, d]);
    }
    return decisions;
  }

  evaluateRequirement(
    rule: Rule,
    opts: { coverage?: number; signed?: boolean } = {},
  ): Decision {
    if (rule.requirement === "provenance_coverage") {
      const threshold = typeof rule.requirementArg === "number" ? rule.requirementArg : 0;
      return (opts.coverage ?? 1.0) >= threshold ? Decision.REQUIRE_OK : Decision.REQUIRE_FAIL;
    }
    if (rule.requirement === "attestation_signed") {
      return Boolean(opts.signed) === Boolean(rule.requirementArg)
        ? Decision.REQUIRE_OK : Decision.REQUIRE_FAIL;
    }
    return Decision.REQUIRE_OK;
  }

  toDict(): Record<string, unknown> {
    return {
      version: this.version,
      rules: this.rules.map(ruleToDict),
      config: this.config.map(c => c.toDict()),
      temporal_rules: this.temporalRules.map(t => ({
        kind: "temporal",
        required_event: t.requiredEvent.toDict(),
        sink: t.sink.toDict(),
        when_preceded: t.whenPreceded?.toDict() ?? null,
        raw: t.raw,
        line: t.line,
      })),
    };
  }

  static fromDict(d: Record<string, unknown>): Policy {
    const pol = new Policy({ version: (d.version as string) ?? "v1" });
    pol.rules = ((d.rules as unknown[]) ?? []).map(r => ruleFromDict(r as Record<string, unknown>));
    pol.config = ((d.config as unknown[]) ?? []).map(c => {
      const cd = c as Record<string, unknown>;
      return new ConfigEntry(cd.key as string, cd.value, (cd.task as string | null) ?? null);
    });
    pol.temporalRules = ((d.temporal_rules as unknown[]) ?? []).map(t => {
      const td = t as Record<string, unknown>;
      const wp = td.when_preceded as Record<string, unknown> | null ?? null;
      return {
        requiredEvent: new EventPredicate(
          (td.required_event as Record<string, string>).kind,
          (td.required_event as Record<string, string>).pattern,
        ),
        sink: new SinkPredicate(
          (td.sink as Record<string, string>).kind,
          (td.sink as Record<string, string>).pattern,
        ),
        whenPreceded: wp ? new EventPredicate(wp.kind as string, wp.pattern as string) : null,
        raw: (td.raw as string) ?? "",
        line: (td.line as number) ?? 0,
      };
    });
    return pol;
  }
}

export function combineDecisions(decisions: Array<[Rule, Decision]>): Decision {
  const order: Partial<Record<Decision, number>> = {
    [Decision.FORBID]: 3,
    [Decision.REQUIRE_FAIL]: 3,
    [Decision.REDACT]: 2,
    [Decision.ALLOW]: 1,
    [Decision.REQUIRE_OK]: 1,
  };
  if (decisions.length === 0) return Decision.ALLOW;
  return decisions.reduce<Decision>((best, [, d]) => {
    const rank = order[d] ?? 3;  // fail-closed on unknown
    return rank > (order[best] ?? 3) ? d : best;
  }, decisions[0][1]);
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

class _Parser {
  private pos = 0;
  private lines: string[];

  private tokens: Token[];
  private source: string;
  constructor(tokens: Token[], source: string) {
    this.tokens = tokens;
    this.source = source;
    this.lines = source.split("\n");
  }

  private peek(offset = 0): Token {
    return this.tokens[Math.min(this.pos + offset, this.tokens.length - 1)];
  }

  private advance(): Token {
    const t = this.tokens[this.pos];
    if (this.pos < this.tokens.length - 1) this.pos++;
    return t;
  }

  private accept(...kinds: TokenKind[]): Token | null {
    if (kinds.includes(this.peek().kind)) return this.advance();
    return null;
  }

  private expect(kind: TokenKind, label?: string): Token {
    const t = this.peek();
    if (t.kind !== kind) this.fail(t, label ?? kind);
    return this.advance();
  }

  private srcLine(line: number): string {
    if (line >= 1 && line <= this.lines.length) return this.lines[line - 1];
    return "";
  }

  private fail(tok: Token, expected: string): never {
    const got = tok.kind !== "EOF" ? tok.value : "<eof>";
    throw new PolicySyntaxError(
      `expected ${expected}, got ${JSON.stringify(got)}`,
      { line: tok.line, col: tok.col, sourceLine: this.srcLine(tok.line), expected, got },
    );
  }

  parse(): Policy {
    const policy = new Policy({ source: this.source });
    while (this.peek().kind !== "EOF") {
      const tok = this.peek();
      const startLine = tok.line;
      if (tok.kind === "KW_FORBID") {
        const rule = this.parseFlowRule("forbid");
        this.accept("DOT");
        rule.line = startLine;
        rule.raw = this.srcLine(startLine).trim();
        policy.rules.push(rule);
      } else if (tok.kind === "KW_ALLOW") {
        const rule = this.parseFlowRule("allow");
        this.accept("DOT");
        rule.line = startLine;
        rule.raw = this.srcLine(startLine).trim();
        policy.rules.push(rule);
      } else if (tok.kind === "KW_REDACT") {
        const rule = this.parseFlowRule("redact");
        this.accept("DOT");
        rule.line = startLine;
        rule.raw = this.srcLine(startLine).trim();
        policy.rules.push(rule);
      } else if (tok.kind === "KW_REQUIRE") {
        const result = this.parseRequireRule();
        this.accept("DOT");
        if ("requiredEvent" in result) {
          // TemporalRule
          (result as TemporalRule).line = startLine;
          (result as TemporalRule).raw = this.srcLine(startLine).trim();
          policy.temporalRules.push(result as TemporalRule);
        } else {
          const rule = result as Rule;
          rule.line = startLine;
          rule.raw = this.srcLine(startLine).trim();
          policy.rules.push(rule);
        }
      } else if (tok.kind === "KW_CONFIG") {
        this.parseConfigRule(policy);
        this.accept("DOT");
      } else {
        this.fail(tok, "forbid|allow|redact|require|config");
      }
    }
    return policy;
  }

  private parseFlowRule(kind: "forbid" | "allow" | "redact"): Rule {
    this.advance(); // consume keyword
    const label = this.parseLabelExpr();
    this.expect("KW_FLOW_TO", "'flow_to'");
    const sink = this.parseSinkPred();
    let condition: Condition | null = null;
    let propagate: PropagateExpr | null = null;
    for (let i = 0; i < 2; i++) {
      if (this.accept("KW_WHERE")) {
        condition = this.parseCondition();
      } else if (this.accept("KW_IF")) {
        propagate = this.parsePropagateExpr();
      } else {
        break;
      }
    }
    return {
      kind, label, sink, condition, propagate,
      requirement: null, requirementArg: null, raw: "", line: 0,
    };
  }

  private parseLabelExpr(): LabelExpr {
    return this.parseOr();
  }

  private parseOr(): LabelExpr {
    let node = this.parseAnd();
    while (this.accept("KW_OR")) {
      node = new OrExpr(node, this.parseAnd());
    }
    return node;
  }

  private parseAnd(): LabelExpr {
    let node = this.parseUnary();
    while (this.accept("KW_AND")) {
      node = new AndExpr(node, this.parseUnary());
    }
    return node;
  }

  private parseUnary(): LabelExpr {
    if (this.accept("KW_NOT")) return new NotExpr(this.parseUnary());
    return this.parseAtom();
  }

  private parseAtom(): LabelExpr {
    if (this.accept("LPAREN")) {
      const expr = this.parseLabelExpr();
      this.expect("RPAREN", "')'");
      return expr;
    }
    this.expect("KW_LABEL", "'label'");
    this.expect("LPAREN", "'('");
    const tok = this.advance();
    let name: string;
    let attrs: Record<string, string> = {};
    if (tok.kind === "STAR") {
      name = "*";
    } else if (tok.kind === "IDENT") {
      name = tok.value;
      if (this.accept("EQUALS")) {
        const valTok = this.advance();
        let val: string;
        if (valTok.kind === "STRING") {
          val = valTok.value.slice(1, -1);
        } else if (valTok.kind === "IDENT" || valTok.kind === "NUMBER") {
          val = valTok.value;
        } else {
          this.fail(valTok, "label value");
        }
        attrs = { [name]: val };
      }
    } else {
      this.fail(tok, "label name or '*'");
    }
    this.expect("RPAREN", "')'");
    return new AtomLabel(name, attrs);
  }

  private parseSinkPred(): SinkPredicate {
    const tok = this.advance();
    if (tok.kind !== "KW_SINK" && tok.kind !== "KW_TOOL" && tok.kind !== "KW_LLM_CALL") {
      this.fail(tok, "sink|tool|llm_call");
    }
    const kind = tok.value;
    this.expect("LPAREN", "'('");
    const nm = this.advance();
    let pattern: string;
    if (nm.kind === "STAR") {
      pattern = "*";
    } else if (nm.kind === "IDENT") {
      pattern = nm.value;
      if (this.accept("STAR")) pattern += "*";
    } else {
      this.fail(nm, "sink name or '*'");
    }
    this.expect("RPAREN", "')'");
    return new SinkPredicate(kind, pattern);
  }

  private parseCondition(): Condition {
    const ident = this.expect("IDENT", "condition LHS identifier");
    const opTok = this.peek();
    const opMap: Partial<Record<TokenKind, string>> = {
      OP_EQ: "==", OP_NE: "!=", OP_LE: "<=", OP_GE: ">=", OP_LT: "<", OP_GT: ">",
    };
    let op: string;
    if (opTok.kind in opMap) {
      this.advance();
      op = opMap[opTok.kind as keyof typeof opMap]!;
    } else if (opTok.kind === "KW_IN") {
      this.advance();
      op = "in";
    } else if (opTok.kind === "KW_NOT") {
      this.advance();
      this.expect("KW_IN", "'in' after 'not'");
      op = "not in";
    } else {
      this.fail(opTok, "condition operator");
    }
    return new Condition(ident.value, op, this.parseRhs());
  }

  private parseRhs(): unknown {
    const tok = this.advance();
    if (tok.kind === "STRING") return tok.value.slice(1, -1);
    if (tok.kind === "NUMBER") {
      return tok.value.includes(".") ? parseFloat(tok.value) : parseInt(tok.value, 10);
    }
    if (tok.kind === "LBRACK") {
      const items: string[] = [];
      if (this.peek().kind !== "RBRACK") {
        while (true) {
          const itemTok = this.advance();
          if (itemTok.kind === "STRING") {
            items.push(itemTok.value.slice(1, -1));
          } else if (itemTok.kind === "IDENT" || itemTok.kind === "NUMBER") {
            items.push(itemTok.value);
          } else {
            this.fail(itemTok, "list item");
          }
          if (!this.accept("COMMA")) break;
        }
      }
      this.expect("RBRACK", "']'");
      return items;
    }
    this.fail(tok, "string, number, or list");
  }

  private parsePropagateExpr(): PropagateExpr {
    this.expect("KW_PROPAGATE", "'propagate'");
    this.expect("LPAREN", "'('");
    this.expect("KW_LABEL", "'label'");
    this.expect("EQUALS", "'='");
    const nameTok = this.expect("IDENT", "label name");
    this.expect("RPAREN", "')'");
    const toOutput = this.accept("KW_TO_OUTPUT") !== null;
    return new PropagateExpr(nameTok.value, toOutput);
  }

  private parseRequireRule(): Rule | TemporalRule {
    this.advance(); // consume 'require'
    const next = this.peek();
    if (next.kind === "KW_PROVENANCE_COVERAGE") {
      this.advance();
      this.expect("LPAREN", "'('");
      const numTok = this.expect("NUMBER", "threshold number");
      this.expect("RPAREN", "')'");
      this.expect("KW_AT", "'at'");
      const sink = this.parseSinkPred();
      const threshold = numTok.value.includes(".") ? parseFloat(numTok.value) : parseInt(numTok.value, 10);
      return {
        kind: "require" as const, label: null, sink,
        condition: null, propagate: null,
        requirement: "provenance_coverage", requirementArg: threshold, raw: "", line: 0,
      };
    }
    if (next.kind === "KW_ATTESTATION") {
      this.advance();
      this.expect("LPAREN", "'('");
      this.expect("KW_SIGNED", "'signed'");
      this.expect("EQUALS", "'='");
      const boolTok = this.advance();
      const signed = boolTok.kind === "KW_TRUE" || boolTok.value.toLowerCase() === "true";
      this.expect("RPAREN", "')'");
      this.expect("KW_AT", "'at'");
      const sink = this.parseSinkPred();
      return {
        kind: "require" as const, label: null, sink,
        condition: null, propagate: null,
        requirement: "attestation_signed", requirementArg: signed, raw: "", line: 0,
      };
    }
    // Temporal rule: require <event_pred> before <sink> [when <event_pred> preceded]
    const reqEvent = this.parseEventPred();
    this.expect("KW_BEFORE", "'before'");
    const sink = this.parseSinkPred();
    let whenPreceded: EventPredicate | null = null;
    if (this.accept("KW_WHEN")) {
      whenPreceded = this.parseEventPred();
      this.expect("KW_PRECEDED", "'preceded'");
    }
    return { requiredEvent: reqEvent, sink, whenPreceded, raw: "", line: 0 };
  }

  private parseEventPred(): EventPredicate {
    const tok = this.peek();
    if (tok.kind === "KW_SINK" || tok.kind === "KW_TOOL" || tok.kind === "KW_LLM_CALL") {
      const sp = this.parseSinkPred();
      return new EventPredicate(sp.kind, sp.pattern);
    }
    const nameTok = this.expect("IDENT", "event name or sink pred");
    return new EventPredicate("event", nameTok.value);
  }

  private parseConfigRule(policy: Policy): void {
    this.advance(); // consume 'config'
    const keyTok = this.expect("IDENT", "config key");
    this.expect("EQUALS", "'='");
    const valTok = this.advance();
    let val: unknown;
    if (valTok.kind === "STRING") {
      val = valTok.value.slice(1, -1);
    } else if (valTok.kind === "NUMBER") {
      val = valTok.value.includes(".") ? parseFloat(valTok.value) : parseInt(valTok.value, 10);
    } else if (valTok.kind === "KW_TRUE") {
      val = true;
    } else if (valTok.kind === "KW_FALSE") {
      val = false;
    } else {
      this.fail(valTok, "string, number, or bool");
    }
    let task: string | null = null;
    if (this.accept("KW_FOR")) {
      this.expect("KW_TASK", "'task'");
      this.expect("LPAREN", "'('");
      const taskTok = this.advance();
      if (taskTok.kind === "STRING") {
        task = taskTok.value.slice(1, -1);
      } else if (taskTok.kind === "IDENT") {
        task = taskTok.value;
      } else {
        this.fail(taskTok, "task name string");
      }
      this.expect("RPAREN", "')'");
    }
    policy.config.push(new ConfigEntry(keyTok.value, val, task));
  }
}

/** Parse a flowwarden policy source string and return a Policy AST. */
export function parsePolicy(source: string): Policy {
  const tokens = tokenize(source);
  return new _Parser(tokens, source).parse();
}
