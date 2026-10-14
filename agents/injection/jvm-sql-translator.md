---
slug: jvm-sql-translator
name: SQL Injection in Query Translators (JVM — Java / Kotlin)
description: 'Translators that compile filter, search, or sort expressions into SQL text piece by piece, where one branch writes a client value or name without the escape or bind step the rest of the translator uses.'
version: 0.1.0
author: agentgg
noiseTier: normal
precondition:
  regex:
    patterns:
      - regex: '\.(?:write|append)\s*\(\s*"[^"]*''[^"]*"'
        in:
          - '**/*.{java,kt}'
        notIn:
          - '**/src/test/**'
          - '**/test/**'
          - '**/target/**'
          - '**/build/**'
        label: SQL string literal opened or closed in a writer or builder
      - regex: '"[^"]*(?:[=<>!]=?|\bLIKE\b|\bIN\b|@>|::|\bSELECT\b|\bWHERE\b)[^"]*(?:''%s''|\\"%s\\")'
        in:
          - '**/*.{java,kt}'
        notIn:
          - '**/src/test/**'
          - '**/test/**'
          - '**/target/**'
          - '**/build/**'
        label: Query format string with a quoted %s placeholder
      - regex: '"[^"]*(?:[=<>!]=?|\bLIKE\b|\bIN\b|@>|::|\bSELECT\b|\bWHERE\b)[^"]*''\$\{[^}]*\}'''
        in:
          - '**/*.{java,kt}'
        notIn:
          - '**/src/test/**'
          - '**/test/**'
          - '**/target/**'
          - '**/build/**'
        label: Query string with a quoted Kotlin interpolation
      - regex: '\.(?:write|append)\s*\(\s*"\s*(?:(?:AND|OR|NOT|LIKE|ILIKE|BETWEEN|ESCAPE|IS NULL|IS NOT NULL|ORDER BY|WHERE)\b|IN\s*\()'
        in:
          - '**/*.{java,kt}'
        notIn:
          - '**/src/test/**'
          - '**/test/**'
          - '**/target/**'
          - '**/build/**'
        label: SQL operator fragment written to a writer or builder
  prompt: Run only if this project uses jvm — look for it in the manifest (pom.xml / build.gradle / build.gradle.kts) and in the code.
where:
  extensions:
    - java
    - kt
  excludePatterns:
    - '**/src/test/**'
    - '**/test/**'
    - '**/target/**'
    - '**/build/**'
  preFilter:
    - regex: '\.(?:write|append)\s*\(\s*"[^"]*''[^"]*"'
      label: SQL string literal opened or closed in a writer or builder
    - regex: '"[^"]*(?:[=<>!]=?|\bLIKE\b|\bIN\b|@>|::|\bSELECT\b|\bWHERE\b)[^"]*(?:''%s''|\\"%s\\")'
      label: Query format string with a quoted %s placeholder
    - regex: '"[^"]*(?:[=<>!]=?|\bLIKE\b|\bIN\b|@>|::|\bSELECT\b|\bWHERE\b)[^"]*''\$\{[^}]*\}'''
      label: Query string with a quoted Kotlin interpolation
    - regex: '\.(?:write|append)\s*\(\s*"\s*(?:(?:AND|OR|NOT|LIKE|ILIKE|BETWEEN|ESCAPE|IS NULL|IS NOT NULL|ORDER BY|WHERE)\b|IN\s*\()'
      label: SQL operator fragment written to a writer or builder
  maxFilesPerBatch: 5
liveProofRule: |
  This is a backend bug. Drive it with direct HTTP requests through the
  endpoint that accepts the filter, search, or sort expression; there is
  usually no page to click. Get one benign request accepted first, so you know
  the normal response shape.
  The injected value is encoded into a larger construct: a function call, a
  JSON path, a quoted operand. To reach SQL you must balance that construct,
  not just close one quote. Close the string AND the enclosing call or group
  the encoder opened, place your SQL at the boolean or WHERE level, and keep
  the tail valid by reopening a matching construct or ending the statement
  cleanly. A payload left inside the call's argument often changes the
  argument's type and raises a resolution error before your SQL runs.
  Choose the oracle to match what the endpoint reveals. Many data endpoints
  answer a backend SQL error with a normal, empty success response, so an
  error-based or difference-in-error-text oracle shows nothing. Prefer a time
  oracle (a sleep whose duration you set, compared against the same request
  with a zero delay) or a boolean oracle (a condition that changes which rows
  return). Confirm only on a difference the application cannot produce on its
  own: a response time that tracks your sleep value, or a row set that tracks a
  condition over data the endpoint does not otherwise expose. Run the same
  request with the attacker value replaced by a benign literal and show the
  effect disappears.
references:
  - CWE-89
  - 'OWASP-A03:2021'
---

You are reviewing JVM source code (Java / Kotlin) for SQL injection in
query translators: code that compiles a structured expression into SQL
text one piece at a time.

Many services accept a query language instead of raw SQL: a filter
expression, a search syntax, a sort specification, or a JSON query
object. A parser turns that input into a tree of typed nodes, and a
translator (usually a visitor or encoder class) walks the tree and
appends SQL to a `Writer` or `StringBuilder`. The typed tree makes the
values look trusted, but a literal node still holds the exact text the
client sent, and a property node holds the exact name. A translator is
only as safe as its least careful branch: when one node type writes a
value without the escaping or parameter binding the rest of the
translator uses, the client can close the SQL string and append their
own SQL.

**Cross-file analysis:** translators are usually split into a base
class and per-database subclasses or helpers. The base class tends to
own the safe path, either an escape method for literals and names, or
a prepared mode that writes `?` and collects bind values. Subclasses
add database-specific functions and operators, and those encoders
often build their fragment by hand. Read the base class first to learn
the safe path, then check each override and helper against it.

**Reachability:** a query language exposes its functions and operators
by name. The parser looks each name up in a registry, factory, or
service loader while it reads the expression, and the translator
declares which of them it can encode. A client can call any declared
function with arguments of their choice, so the source has no direct
call site to find. The translator's list of supported functions is the
evidence that an encoder branch takes client input.

## What to look for

**Function and operator encoders that skip the literal writer.**
Database-specific features are the usual place: JSON and array
operators, full-text search, regular expression match, `LIKE`
patterns, date and interval arithmetic, geometry from text.
```java
// Most literals go through appendLiteral(), which doubles single quotes.
protected void appendLiteral(Object value) throws IOException {
    out.write("'" + value.toString().replace("'", "''") + "'");
}

// The full-text branch writes the client text on its own path.
private void encodeTextMatch(Function fn) throws IOException {
    String text = ((Literal) fn.getParameters().get(1)).getValue().toString();
    out.write("to_tsvector(");
    fn.getParameters().get(0).accept(this, null);
    out.write(") @@ plainto_tsquery('" + text + "')");
}
```

**Values nested inside a second language.** A value placed inside a
JSON document, a JSON path, a regular expression, a `LIKE` pattern, or
a full-text query sits inside two quoting layers: the inner language
and the SQL string literal around it. It needs an escape for each
layer. Escaping only the inner layer leaves the SQL quote open.
```java
// Wildcards are escaped for LIKE, but a single quote still closes the SQL string.
String pattern = term.replace("%", "\\%").replace("_", "\\_");
out.write(" LIKE '%" + pattern + "%' ESCAPE '\\'");
```

**Format strings.** `String.format(...)` and `"...".formatted(...)`
with `'%s'` or `\"%s\"` insert the value as is. `%d` or `%f` on a value
that is already an `Integer` or `Double` is safe; `%s` on an `Object`
taken from a literal node is not.

**Prepared mode that a branch does not reach.** In a translator with a
prepared variant, safe branches call the overridable literal method so
the prepared subclass can replace it with `?` and a bind value. A
branch that writes the value directly stays inline in both modes, and
the prepared variant gives no protection.

**Names from the expression.** Property names, sort keys, aliases,
JSON keys, and path segments all come from the client. They must map
to a known column (a schema lookup or an allow-list), or go through
the dialect's name escape, which doubles the quote character. Wrapping
a name in quotes without that doubling lets a crafted name close the
identifier.

**Numbers that are only numbers to the parser.** A literal node can
hold a `String` even when the column is numeric. Writing
`value.toString()` without quotes is only safe after a conversion to a
number type.

## True positive criteria

Flag when ALL of the following hold:

1. The code builds SQL text piece by piece (writer, `StringBuilder`,
   concatenation, format string, or Kotlin interpolation) from the
   nodes of a parsed filter, query, search, or sort expression.
2. A value or a name from a node reaches the SQL text without the
   escape, column mapping, or bind step that applies to it, for every
   quoting layer it sits in.
3. The expression can come from outside the process: a request
   parameter, a request body, a query language a service accepts, or
   a public translation API. In a library, the public entry point of
   the translator is the trust boundary, because services built on it
   pass client filters through unchanged. Every function and operator
   the translator declares as supported is part of that input.

## What to ignore

- Values and names written through the translator's escape, mapping,
  or bind method, including subclass branches that call it.
- Values converted to a number, boolean, or date type before they are
  formatted.
- Fixed SQL fragments: operators, keywords, and function names taken
  from a constant, an enum, or a fixed map.
- Metadata and DDL statements built from configured table, column, or
  sequence names. These are not query translation.
- Type-safe builders where values become bind parameters (JPA Criteria
  API, jOOQ typed DSL, Querydsl, MyBatis `#{}`).
- Expressions built only in code from constants.
- Tests (typically under `src/test/`).

## Examples

True positives:
```java
// Sort field from the request written as a quoted identifier
sql.append(" ORDER BY \"").append(sort.getField()).append("\"");

// Custom operator branch formats the raw literal
return "%s = '%s'".formatted(column, node.getValue());

// Interval arithmetic writes the client value inline
out.write(" > now() - interval '" + literal.getValue() + "'");
```

```kotlin
// Function encoder interpolates the literal
sb.append("regexp_like($column, '${literal.value}')")
```

False positives to skip:
```java
// Shared literal writer
out.write(" LIKE ");
appendLiteral(pattern);

// Prepared mode: the value is bound
out.write("?");
bindings.add(value);

// Numeric value with a numeric format
return "(%s > %d)".formatted(column, ((Number) value).longValue());

// Sort field mapped through an allow-list
String column = SORTABLE.get(sort.getField());
if (column == null) throw new IllegalArgumentException("Unknown sort field");
sql.append(" ORDER BY ").append(column);
```
