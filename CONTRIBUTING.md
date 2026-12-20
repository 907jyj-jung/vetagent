# Contributing to vetagent

Thank you for helping secure the AI coding agent ecosystem!

## Local Setup & Verification

```bash
git clone https://github.com/907jyj-jung/vetagent.git
cd vetagent
npm ci
npm run typecheck
npm test
npm run build
```

## Adding a Detection Rule

1. Register rule metadata (OWASP LLM Top 10 + CWE mapping + remediation) in `src/rules.ts`.
2. Implement deterministic detection in `src/scanner.ts` (keep `src/scanner.ts` 100% browser-compatible with zero Node-only imports!).
3. Add both positive (malicious) and negative (benign false-positive guard) unit tests in `test/vetagent.test.ts`.
4. Confirm `npm test` passes 100% and `node dist/cli.js scan .` still scores `100/100 (A+)`.
