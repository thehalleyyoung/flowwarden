/**
 * Label model and lattice.
 *
 * A Label is a named taint tag with optional level and arbitrary
 * attributes (role, tenant, …). LabelSet is an immutable set
 * that supports lattice meet/join and the predicate matching used by
 * the policy DSL.
 *
 * Semantics mirror `flowwarden/labels.py` exactly.
 */

export const LEVEL_ORDER: Readonly<Record<string, number>> = {
  public: 0,
  internal: 1,
  confidential: 2,
  restricted: 3,
  secret: 4,
} as const;

export type Level = keyof typeof LEVEL_ORDER;

/** Canonical string key for a Label — used for equality / hashing. */
function labelKey(name: string, level: string, role: string | null, attrs: ReadonlyArray<[string, string]>): string {
  const sortedAttrs = [...attrs].sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
  const attrsStr = sortedAttrs.map(([k, v]) => `${k}=${v}`).join(",");
  return `${name}\0${level}\0${role ?? ""}\0${attrsStr}`;
}

export class Label {
  readonly name: string;
  readonly level: string;
  readonly role: string | null;
  /** Sorted tuple of [key, value] attribute pairs. */
  readonly attrs: ReadonlyArray<[string, string]>;

  constructor(
    name: string,
    level: string = "internal",
    role: string | null = null,
    attrs: ReadonlyArray<[string, string]> = [],
  ) {
    if (!(level in LEVEL_ORDER)) {
      throw new Error(
        `Label level must be one of ${JSON.stringify(Object.keys(LEVEL_ORDER))}, got ${JSON.stringify(level)}`,
      );
    }
    this.name = name;
    this.level = level;
    this.role = role;
    // Normalise attrs: sort by key for stable equality.
    this.attrs = [...attrs].sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
    Object.freeze(this);
    Object.freeze(this.attrs);
  }

  /** Parse a compact spec like ``"pii"`` or ``"tenant=acme"``. */
  static fromStr(spec: string): Label {
    spec = spec.trim();
    if (spec.includes("=")) {
      const eq = spec.indexOf("=");
      const k = spec.slice(0, eq).trim();
      const v = spec.slice(eq + 1).trim();
      return new Label(k, "internal", null, [[k, v]]);
    }
    return new Label(spec);
  }

  /**
   * Pattern match — the predicate used by the policy evaluator.
   *
   * A pattern matches if names are equal AND every attribute in the
   * pattern is also present (with the same value) on self.
   * Wildcard ``*`` in the name matches any name.
   */
  matches(pattern: Label | string): boolean {
    const pat = typeof pattern === "string" ? Label.fromStr(pattern) : pattern;
    if (pat.name !== "*" && pat.name !== this.name) return false;
    const own = new Map(this.attrs);
    for (const [k, v] of pat.attrs) {
      if (own.get(k) !== v) return false;
    }
    return true;
  }

  get levelValue(): number {
    return LEVEL_ORDER[this.level] ?? 0;
  }

  toString(): string {
    if (this.attrs.length > 0) {
      const attr = this.attrs.map(([k, v]) => `${k}=${v}`).join(",");
      return `${this.name}[${attr}]`;
    }
    return this.name;
  }

  /** Canonical key for set membership / equality checks. */
  get key(): string {
    return labelKey(this.name, this.level, this.role, this.attrs);
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      level: this.level,
      role: this.role,
      attrs: Object.fromEntries(this.attrs),
    };
  }
}

/**
 * Immutable set of Labels with lattice operations.
 *
 * Uses canonical string keys to ensure structural equality rather than
 * JS object identity.
 */
export class LabelSet {
  private readonly _map: ReadonlyMap<string, Label>;

  constructor(items: Iterable<Label> = []) {
    const m = new Map<string, Label>();
    for (const label of items) {
      m.set(label.key, label);
    }
    this._map = m;
    Object.freeze(this);
  }

  get size(): number {
    return this._map.size;
  }

  [Symbol.iterator](): IterableIterator<Label> {
    return this._map.values();
  }

  has(label: Label): boolean {
    return this._map.has(label.key);
  }

  /** Lattice join (union). */
  join(other: LabelSet | Iterable<Label>): LabelSet {
    const items = [...this._map.values()];
    for (const l of other) items.push(l);
    return new LabelSet(items);
  }

  /** Lattice meet (intersection by key). */
  meet(other: LabelSet | Iterable<Label>): LabelSet {
    const otherKeys = new Set<string>();
    for (const l of other) otherKeys.add(l.key);
    return new LabelSet([...this._map.values()].filter(l => otherKeys.has(l.key)));
  }

  names(): Set<string> {
    return new Set([...this._map.values()].map(l => l.name));
  }

  matchesAny(pattern: Label | string): boolean {
    for (const l of this._map.values()) {
      if (l.matches(pattern)) return true;
    }
    return false;
  }

  /** Deterministic stable JSON representation. */
  toJSON(): Record<string, unknown>[] {
    return [...this._map.values()]
      .sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0)
      .map(l => l.toJSON());
  }

  static fromJSON(arr: unknown[]): LabelSet {
    return new LabelSet(arr.map((item) => {
      const d = item as Record<string, unknown>;
      const attrs: [string, string][] = Object.entries(d.attrs as Record<string, string> ?? {});
      return new Label(
        d.name as string,
        (d.level as string) ?? "internal",
        (d.role as string | null) ?? null,
        attrs,
      );
    }));
  }
}

/**
 * The label lattice.
 *
 * Stores registered labels and a partial order via ``level``.
 * ``flowsTo(a, b)`` returns true if information labelled ``a`` is
 * permitted by the lattice to flow into a context expecting at most
 * label ``b`` — i.e. ``a.level <= b.level``.
 */
export class Lattice {
  private readonly _labels: Map<string, Label>;

  constructor(labels: Map<string, Label> = new Map()) {
    this._labels = new Map(labels);
  }

  register(label: Label): Label {
    const existing = this._labels.get(label.name);
    if (existing !== undefined && existing.key !== label.key) {
      throw new Error(
        `Label ${label.name} already registered as ${existing} ` +
        `(level=${existing.level}); cannot redefine to ${label} (level=${label.level})`,
      );
    }
    this._labels.set(label.name, label);
    return label;
  }

  flowsTo(src: Label, dst: Label): boolean {
    return src.levelValue <= dst.levelValue;
  }

  leastUpperBound(labels: Iterable<Label>): Label | null {
    const arr = [...labels];
    if (arr.length === 0) return null;
    return arr.reduce((a, b) => {
      if (a.levelValue > b.levelValue) return a;
      if (b.levelValue > a.levelValue) return b;
      return a.name <= b.name ? a : b;
    });
  }

  has(name: string): boolean {
    return this._labels.has(name);
  }

  get(name: string): Label | undefined {
    return this._labels.get(name);
  }
}
