/**
 * Minimal JSON Schema (draft 2020-12) validator covering the subset of
 * keywords used in the flowwarden wire-format schemas.
 *
 * Supported keywords:
 *   type, required, properties, additionalProperties,
 *   $ref, $defs, items, minItems, maxItems,
 *   minimum, maximum, const, enum, pattern,
 *   oneOf, allOf, anyOf
 *
 * Unknown keywords are silently ignored.
 */

export interface SchemaError {
  path: string;
  message: string;
}

export interface ValidationResult {
  valid: boolean;
  errors: SchemaError[];
}

type SchemaDoc = Record<string, unknown>;

function pathJoin(base: string, part: string | number): string {
  if (base === "") return String(part);
  return `${base}/${part}`;
}

function validate(
  value: unknown,
  schema: SchemaDoc,
  root: SchemaDoc,
  path: string,
  errors: SchemaError[],
): void {
  // Resolve $ref
  if (typeof schema["$ref"] === "string") {
    const ref = schema["$ref"] as string;
    if (ref.startsWith("#/$defs/")) {
      const defKey = ref.slice("#/$defs/".length);
      const defs = root["$defs"] as Record<string, SchemaDoc> | undefined;
      const resolved = defs?.[defKey];
      if (!resolved) {
        errors.push({ path, message: `Unresolvable $ref: ${ref}` });
        return;
      }
      validate(value, resolved, root, path, errors);
      return;
    }
    // Unsupported ref — skip
    return;
  }

  // type
  if ("type" in schema) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some(t => checkType(value, t as string))) {
      errors.push({ path, message: `expected type ${JSON.stringify(schema.type)}, got ${typeOf(value)}` });
      return;
    }
  }

  // const
  if ("const" in schema) {
    if (!deepEqual(value, schema.const)) {
      errors.push({ path, message: `expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}` });
    }
    return;
  }

  // enum
  if (Array.isArray(schema.enum)) {
    if (!(schema.enum as unknown[]).some(e => deepEqual(value, e))) {
      errors.push({ path, message: `value not in enum ${JSON.stringify(schema.enum)}` });
    }
    return;
  }

  // oneOf
  if (Array.isArray(schema.oneOf)) {
    const matchCount = (schema.oneOf as SchemaDoc[]).filter(s => {
      const sub: SchemaError[] = [];
      validate(value, s, root, path, sub);
      return sub.length === 0;
    }).length;
    if (matchCount !== 1) {
      errors.push({ path, message: `oneOf: expected exactly 1 match, got ${matchCount}` });
    }
    return;
  }

  // allOf
  if (Array.isArray(schema.allOf)) {
    for (const sub of schema.allOf as SchemaDoc[]) {
      validate(value, sub, root, path, errors);
    }
  }

  // anyOf
  if (Array.isArray(schema.anyOf)) {
    const anyMatch = (schema.anyOf as SchemaDoc[]).some(s => {
      const sub: SchemaError[] = [];
      validate(value, s, root, path, sub);
      return sub.length === 0;
    });
    if (!anyMatch) {
      errors.push({ path, message: `anyOf: no schema matched` });
    }
  }

  // String-specific
  if (typeof value === "string") {
    if (typeof schema.pattern === "string") {
      const re = new RegExp(schema.pattern);
      if (!re.test(value)) {
        errors.push({ path, message: `string does not match pattern ${JSON.stringify(schema.pattern)}` });
      }
    }
    if (typeof schema.minLength === "number" && value.length < schema.minLength) {
      errors.push({ path, message: `string length ${value.length} < minLength ${schema.minLength}` });
    }
    if (typeof schema.maxLength === "number" && value.length > schema.maxLength) {
      errors.push({ path, message: `string length ${value.length} > maxLength ${schema.maxLength}` });
    }
  }

  // Number-specific
  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      errors.push({ path, message: `${value} < minimum ${schema.minimum}` });
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      errors.push({ path, message: `${value} > maximum ${schema.maximum}` });
    }
  }

  // Object-specific
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;

    // required
    if (Array.isArray(schema.required)) {
      for (const key of schema.required as string[]) {
        if (!(key in obj)) {
          errors.push({ path: pathJoin(path, key), message: `required property missing` });
        }
      }
    }

    // properties
    if (schema.properties && typeof schema.properties === "object") {
      for (const [key, propSchema] of Object.entries(schema.properties as Record<string, SchemaDoc>)) {
        if (key in obj) {
          validate(obj[key], propSchema, root, pathJoin(path, key), errors);
        }
      }
    }

    // additionalProperties: false
    if (schema.additionalProperties === false) {
      const allowed = new Set(Object.keys(schema.properties as object ?? {}));
      for (const key of Object.keys(obj)) {
        if (!allowed.has(key)) {
          errors.push({ path: pathJoin(path, key), message: `additional property not allowed` });
        }
      }
    }
  }

  // Array-specific
  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      errors.push({ path, message: `array length ${value.length} < minItems ${schema.minItems}` });
    }
    if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
      errors.push({ path, message: `array length ${value.length} > maxItems ${schema.maxItems}` });
    }
    if (schema.items && typeof schema.items === "object" && !Array.isArray(schema.items)) {
      for (let i = 0; i < value.length; i++) {
        validate(value[i], schema.items as SchemaDoc, root, pathJoin(path, i), errors);
      }
    }
  }
}

function checkType(value: unknown, type: string): boolean {
  switch (type) {
    case "null": return value === null;
    case "boolean": return typeof value === "boolean";
    case "integer": return typeof value === "number" && Number.isInteger(value);
    case "number": return typeof value === "number";
    case "string": return typeof value === "string";
    case "array": return Array.isArray(value);
    case "object": return value !== null && typeof value === "object" && !Array.isArray(value);
    default: return false;
  }
}

function typeOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return false;
  if (typeof a === "object") {
    if (Array.isArray(a) !== Array.isArray(b)) return false;
    if (Array.isArray(a) && Array.isArray(b)) {
      if (a.length !== b.length) return false;
      return a.every((v, i) => deepEqual(v, (b as unknown[])[i]));
    }
    const ao = a as Record<string, unknown>;
    const bo = b as Record<string, unknown>;
    const ak = Object.keys(ao);
    const bk = Object.keys(bo);
    if (ak.length !== bk.length) return false;
    return ak.every(k => deepEqual(ao[k], bo[k]));
  }
  return false;
}

/** Validate a value against a JSON Schema document. */
export function validateSchema(value: unknown, schema: SchemaDoc): ValidationResult {
  const errors: SchemaError[] = [];
  validate(value, schema, schema, "", errors);
  return { valid: errors.length === 0, errors };
}
