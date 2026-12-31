# Contributing to Sentinel

We welcome contributions that make Sentinel better, faster, and more secure.

## Getting Started

1. Open an [issue](https://github.com/javier20dev25/sentinel-cloud/issues) first to discuss the change you want to make.
2. Fork the repository and create a feature branch.
3. Make your changes following the guidelines below.
4. Submit a pull request with a clear title and description.

## Code Style

- 2-space indentation
- No semicolons
- Use `const` and `let`, never `var`
- Follow existing patterns in the codebase
- Use TypeScript strict mode

## Adding SAST Rules

Detection rules live in `src/core/lite/lite_scanner.ts`.

Each rule has:
- `type`: unique identifier (e.g. `'SECRET_AWS_KEY'`)
- `severity`: `'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'`
- `pattern`: regex to match against code
- `description`: human-readable explanation
- `filePattern`: optional file filter (e.g. `*.env`)

Run `npm run build:cli` and test with `sentinel scan <test-file>`.

## Pull Request Process

1. All PRs are automatically scanned by **Sentinel PR Bot** before review.
2. Ensure TypeScript compiles cleanly: `npm run build:cli`
3. Update `sentinel guide` output if adding/changing commands.
4. Keep PRs focused — one feature or fix per PR.
5. Malicious PRs will be blocked and reported.

## Testing

Currently there is no automated test suite. Manual testing:

```bash
npm run build:cli
node dist/cli/main.js scan ./test-file.js
node dist/cli/main.js verify-pkg <package> --details
node dist/cli/main.js doctor --deep
node dist/cli/main.js hub
```

## Questions?

Open an issue or reach out via the repository's discussion board.
