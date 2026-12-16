# `AC-NEXUS/1` Conformance Test Vectors

This directory contains language-agnostic conformance test vectors for implementing the **[`AC-NEXUS/1`](../docs/AC-NEXUS-1-PROTOCOL.md)** prompt-injection-safe inter-agent message envelope in any language (Python, TypeScript, Go, Rust, etc.).

## Files

- `ac-nexus-1-vectors.json` — Pure-ASCII JSON vector suite covering:
  - **`roundtrip_vectors`**: Inputs formatted with `format_nexus_envelope` and parsed back with `parse_nexus_envelope`, verifying exact single-occurrence boundary delimiters, ANSI/C0 stripping, Unicode line-separator normalization (`\r`, `\r\n`, `\u0085`, `\u2028`, `\u2029`), bijective backslash escaping of delimiter-lookalike body lines, reply footer integrity, and header identifier allowlisting (`[A-Za-z0-9._:/-]`).
  - **`reject_vectors`**: Malformed, missing-delimiter, wrong-protocol, or tampered inputs that every compliant parser **MUST reject** (return `null` / `None` / error).

## Running Against the Reference Client

```bash
python3 -W error::ResourceWarning -m unittest tests/test_conformance.py -v
```

Implementing `AC-NEXUS/1` in another language or agent runtime? Load `conformance/ac-nexus-1-vectors.json` in your own test suite — passing every vector guarantees wire-level compatibility and boundary-spoofing resistance.
