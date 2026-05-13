# flowwarden Policy DSL Reference

The `.fw` policy DSL controls how flowwarden enforces data-flow rules for AI
agent applications. This document is the authoritative reference for the
grammar, semantics, and operator-precedence rules. The canonical grammar
source is [`grammar/policy.lark`](../grammar/policy.lark); this document
explains it in human-readable form.

---

## Statement forms

A policy file is a sequence of **statements** separated by `.` (period).
Comments begin with `#` and run to end-of-line. Keywords are
**case-insensitive** (`FORBID`, `Forbid`, and `forbid` are equivalent).

```
program        := { statement "." } EOF
statement      := flow_rule | require_rule | config_rule
```

---

## Flow rules

```
flow_rule := flow_kind label_expr "flow_to" sink_pred
             [ "where" cond_expr ]
             [ "if" propagate_expr ]
flow_kind := "forbid" | "allow" | "redact"
```

**Examples**

```fw
forbid label(pii) flow_to tool(*).
allow  label(pii) flow_to tool(summariser).
redact label(phi) flow_to sink(log_sink).

# Conditional: fire only when the context matches the predicate.
forbid label(pii) flow_to tool(*) where tool.zone == "prod".

# Compound condition (see precedence table below).
forbid label(pii) flow_to tool(*) where tool.zone == "prod" and tool.tenant != "internal".

# Label-attribute predicate.
forbid label(pii) flow_to tool(*) where label.level == "confidential".

# Propagate guard: allow only when the label propagated to output.
allow label(pii) flow_to tool(export) if propagate(label=pii) to_output.
```

---

## Label expressions

Label expressions select which data labels the rule applies to. They appear
immediately after the flow kind.

```
label_expr := or_expr
or_expr    := and_expr ( "or" and_expr )*
and_expr   := unary   ( "and" unary )*
unary      := "not" unary | atom
atom       := "label" "(" ( NAME | NAME "=" VALUE | "*" ) ")"
            | "(" label_expr ")"
```

### Operator precedence (label expressions)

| Priority | Operator | Associativity |
|----------|----------|---------------|
| 3 (highest) | `not` | Right-to-left (prefix) |
| 2 | `and` | Left-to-right |
| 1 (lowest) | `or`  | Left-to-right |

Use parentheses to override the default precedence.

**Examples**

```fw
# Any pii or phi label:
forbid label(pii) or label(phi) flow_to tool(*).

# pii with a specific attribute value:
forbid label(pii, level=confidential) flow_to tool(*).

# Any label:
forbid label(*) flow_to sink(public_log).

# Compound: (pii or phi) and not label(public):
forbid (label(pii) or label(phi)) and not label(public) flow_to tool(*).
```

---

## Sink predicates

```
sink_pred := sink_kind "(" sink_name ")"
sink_kind := "sink" | "tool" | "llm_call"
sink_name := "*" | NAME | NAME "*"   (suffix wildcard)
```

`tool(*)` matches any tool call. `tool(send_*)` matches tools whose name
starts with `send_`.

---

## Condition expressions (`where` clause)

The `where` clause accepts arbitrary boolean compositions of atomic
comparison predicates. The LHS of each comparison may be:

* A **context attribute path** (`tool.tenant`, `model.name`) — resolved
  against the runtime context dict passed to `Policy.evaluate_flow()`.
* A **label attribute path** (`label.level`, `label.name`) — evaluated
  *existentially*: the predicate is true if **any** label in the flow's
  `LabelSet` satisfies it.

```
cond_expr  := cond_or
cond_or    := cond_and  ( "or"  cond_and  )*
cond_and   := cond_not  ( "and" cond_not  )*
cond_not   := "not" cond_not | cond_atom
cond_atom  := "(" cond_expr ")"
            | condition_lhs cond_op rhs
cond_op    := "==" | "!=" | "<" | "<=" | ">" | ">=" | "in" | "not" "in"
rhs        := STRING | NUMBER | "[" item { "," item } "]"
```

### Operator precedence (condition expressions)

| Priority | Operator | Associativity |
|----------|----------|---------------|
| 3 (highest) | `not` | Right-to-left (prefix) |
| 2 | `and` | Left-to-right |
| 1 (lowest) | `or`  | Left-to-right |

This matches standard SQL / Python boolean precedence.

### Comparison operators

| Operator | Meaning | Operand types |
|----------|---------|---------------|
| `==` | Equal | string, number |
| `!=` | Not equal | string, number |
| `<` | Less than | number |
| `<=` | Less than or equal | number |
| `>` | Greater than | number |
| `>=` | Greater than or equal | number |
| `in` | Value is a member of the list | string or number in list |
| `not in` | Value is not a member of the list | string or number in list |

Numeric comparisons coerce both sides to `float`. If coercion fails, the
comparison returns `False` (non-error, fail-open for numeric ops).

**Examples**

```fw
# Simple equality:
forbid label(pii) flow_to tool(*) where tool.tenant == "external".

# Range check:
forbid label(pii) flow_to tool(*) where model.temperature >= 1.0.

# List membership:
forbid label(pii) flow_to tool(*) where tool.zone in ["prod", "staging"].

# not in:
allow label(pii) flow_to tool(*) where tool.zone not in ["prod"].

# Compound boolean (and/or/not + parentheses):
forbid label(pii) flow_to tool(*) where
    (tool.zone == "prod" or tool.zone == "staging")
    and not label.level == "public".
```

---

## Propagate clause

```
propagate_expr := "propagate" "(" "label" "=" NAME ")" [ "to_output" ]
```

Guards an `allow` rule: the rule fires only when the named label has
propagated through the provenance graph (and, if `to_output` is present,
only when it reached an output node).

```fw
allow label(pii) flow_to tool(export)
    if propagate(label=pii) to_output.
```

---

## Require rules

### Provenance coverage

```fw
require provenance_coverage(0.9) at tool(export).
```

Fires a `REQUIRE_FAIL` decision when fewer than 90 % of output tokens can
be traced to an attested source.

### Attestation

```fw
require attestation(signed=true) at sink(audit_log).
```

Fires `REQUIRE_FAIL` when the agent run does not carry a valid signed
attestation before reaching `audit_log`.

### Temporal (event ordering)

```fw
require authority_check before tool(delete_record).
require audit_event before tool(export) when pii_accessed preceded.
```

Enforces that a named event (`authority_check`) has been emitted before
the sink is reached. The optional `when X preceded` modifier makes the
rule conditional on a prior event.

---

## Config rules

```
config_rule := "config" NAME "=" ( NUMBER | STRING ) [ "for" "task" "(" STRING ")" ]
```

Sets a named parameter, optionally scoped to a task name.

```fw
config embedding_theta = 0.7.
config embedding_theta = 0.9 for task("sensitive_query").
```

---

## Full grammar (reference)

The complete grammar lives in [`grammar/policy.lark`](../grammar/policy.lark).
All of the above is derived from that single source.
