# B4 — EvidenceGraph 2.0

## Status: DRAFT — Source→Sink causal path model.

---

## 1. Model

```
SOURCE (user input, env, network, file, argv, cookie, header)
  ↓
PROPAGATOR* (assignments, returns, parameter passing, object properties)
  ↓
TRANSFORM* (encode, decode, hash, format, parse, concat)
  ↓
BOUNDARY (network boundary, file boundary, exec boundary, prototype boundary)
  ↓
SINK (exec, eval, network send, file write, prototype mutation, SQL query)
```

Each edge in the path has:

```json
{
  "file": "utils.js",
  "line": 42,
  "symbol": "child_process.exec",
  "operation": "function_call",
  "confidence": 0.9
}
```

---

## 2. Source Types

| Source | Description | Example |
|--------|-------------|---------|
| USER_INPUT | Direct user input | `req.body`, `process.argv` |
| ENV | Environment variable | `process.env.SECRET` |
| NETWORK | Data from network | `fetch(url).then(r => r.json())` |
| FILE | Data from file system | `fs.readFileSync(path)` |
| COOKIE | HTTP cookie | `req.cookies.session` |
| HEADER | HTTP header | `req.headers.authorization` |
| ARGV | Command line argument | `process.argv[2]` |
| GLOBAL | Global variable | `global.config` |
| PROTOTYPE | Prototype property | `obj.__proto__` |

---

## 3. Sink Types

| Sink | Description | Risk |
|------|-------------|------|
| EXEC | Command execution | HIGH |
| EVAL | Code evaluation | HIGH |
| NETWORK_SEND | Data sent to network | HIGH |
| FILE_WRITE | Data written to file | MEDIUM |
| PROTOTYPE_MUTATION | Prototype property modified | HIGH |
| SQL_QUERY | SQL query execution | HIGH |
| TEMPLATE_INJECTION | Template literal evaluation | HIGH |
| REGEX | ReDoS-vulnerable regex | MEDIUM |
| DESERIALIZATION | Object deserialization | HIGH |

---

## 4. Path Confidence Levels

| Level | Definition | Use |
|-------|-----------|-----|
| CONFIRMED | All steps verified, no assumptions | BLOCK |
| LIKELY | Most steps verified, minor gaps | REVIEW |
| WEAK | Some steps assumed, gaps exist | REVIEW |
| UNKNOWN | Insufficient data | UNKNOWN |

---

## 5. Path Structure

```json
{
  "pathId": "uuid",
  "source": {
    "type": "USER_INPUT",
    "file": "index.js",
    "line": 15,
    "symbol": "req.body.name"
  },
  "steps": [
    {
      "file": "utils.js",
      "line": 22,
      "symbol": "sanitize",
      "operation": "function_call",
      "confidence": 0.9
    },
    {
      "file": "utils.js",
      "line": 30,
      "symbol": "child_process.exec",
      "operation": "function_call",
      "confidence": 0.85
    }
  ],
  "sink": {
    "type": "EXEC",
    "file": "utils.js",
    "line": 30,
    "symbol": "child_process.exec"
  },
  "activation": "RUNTIME",
  "reachability": "REACHABLE",
  "confidence": 0.88,
  "transformations": ["string.concat", "encode.base64"]
}
```

---

## 6. Capability Mapping

| Capability | Source | Sink | Transform |
|-----------|--------|------|-----------|
| fetch | NETWORK | NETWORK_SEND | - |
| child_process | USER_INPUT | EXEC | - |
| eval | USER_INPUT | EVAL | - |
| fs.write | USER_INPUT | FILE_WRITE | - |
| Object.assign | USER_INPUT | PROTOTYPE_MUTATION | - |
| crypto | USER_INPUT | NETWORK_SEND | encode |
| Buffer | USER_INPUT | NETWORK_SEND | decode |

---

## 7. Relationship to CapabilityGraph

CapabilityGraph detects: `child_process` exists in package
EvidenceGraph 2.0 detects: `req.body → child_process.exec` (confirmed path)

CapabilityGraph is a prerequisite. EvidenceGraph 2.0 provides the flow context.

---

## 8. Implementation Notes

1. Uses ProgramGraph for import/export resolution
2. Taint tracking follows assignments and function calls
3. Cross-file analysis via import/export edges
4. Dynamic require → path confidence drops to WEAK
5. eval() → path confidence drops to WEAK
6. Prototype pollution tracked via Object.assign, target[key] patterns
