# B4 — Prototype Pollution

## Status: DRAFT — Separate mutation sink from exploit.

---

## 1. Problem

Prototype pollution detection produces false positives on express, socket.io, mongoose because:

- `Object.assign(target, source)` is common in legitimate code
- `target[key] = value` is ubiquitous
- The detector conflates mutation sink presence with exploitability

---

## 2. Three-Layer Model

```
MUTATION_SINK
    ↓
Object.assign, target[key] = value, ∂(target)[key] = value
    ↓
SINK_PRESENT (not a verdict)

+

ATTACKER_CONTROLLED_SOURCE
    ↓
req.body, req.params, req.query, URL params, user input
    ↓
USER_CONTROLLED (evidence entry)

+

CAUSAL_PATH
    ↓
attacker source → mutation sink (confirmed flow)
    ↓
EXPLOITABLE_PROTOTYPE_POLLUTION
```

---

## 3. Verdict Rules

| Combination | Verdict |
|-------------|---------|
| MUTATION_SINK only | PRESENCE (PASS) |
| MUTATION_SINK + USER_CONTROLLED | REVIEW |
| MUTATION_SINK + USER_CONTROLLED + CAUSAL_PATH | BLOCK |
| MUTATION_SINK + LEGITIMATE_SOURCE | PASS |

---

## 4. Regression Targets (NOT Whitelists)

These packages must PASS under the generic rules. They are regression targets, not exceptions.

The mechanism is: generic rule (no attacker-controlled source + no causal path) -> PASS. NOT: package name check -> PASS.

| Package | Why it must PASS | Generic rule that covers it |
|---------|-----------------|---------------------------|
| express | Object.assign is framework internal, not attacker-controlled | No USER_CONTROLLED source reaches mutation sink |
| socket.io | target[key] is event handler registration | Source is LEGITIMATE, not attacker-controlled |
| mongoose | schema.extend is schema definition | No attacker-controlled input in path |
| lodash | _.assign is utility function | Source is LEGITIMATE |

**Verification**: The same generic rules must ALSO produce BLOCK on a synthetic exploit:

```json
{
  "source": "req.body",
  "sink": "Object.assign(target, attackerInput)",
  "path": ["index.js:10", "handler.js:22"],
  "verdict": "BLOCK"
}
```

If express PASS requires a package-specific exception, the rule is wrong.

---

## 5. Implementation Notes

1. Sink detection: regex for Object.assign, target[key], etc.
2. Source classification: req.body = USER_CONTROLLED, hardcoded = LEGITIMATE
3. Flow analysis: EvidenceGraph 2.0 traces source→sink
4. No BLOCK without confirmed causal path
5. Tests against express, socket.io, mongoose for regression
