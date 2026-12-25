# MCP-SecLint Configuration Guide

## Overview

MCP-SecLint supports JavaScript and TypeScript source analysis. The configuration system lets you customize:
- Which JS/TS file extensions to scan
- Which paths are treated as tests and skipped by analyzers
- Which directories or files are excluded
- Which analyzers are enabled and what severity they use

## Configuration Files

### Built-in defaults

`defaults.json` contains the built-in configuration. Prefer creating a project-level `.mcp-lint.json` instead of editing the defaults.

### User config

Create `.mcp-lint.json` in your project root, or pass a custom path:
- CLI: `mcp-lint --config custom-config.json`
- GitHub Action: `config: custom-config.json`

Only specify settings you want to override.

How the file is found:
- Without `--config`, the CLI reads `.mcp-lint.json` from the current directory and, if there is none, from the directory being scanned. No configuration file is fine: the defaults are used.
- A file named with `--config` must exist and contain a JSON object. Otherwise the CLI stops with exit code `2`.
- The configuration is plain JSON data. It can only tune the analysis; it cannot load code.

## Configuration Schema

### Global Settings

```json
{
  "global": {
    "fileExtensions": [".js", ".cjs", ".mjs", ".ts", ".tsx", ".mts", ".cts", ".jsx"],
    "testFilePatterns": [".test.", ".spec.", "__tests__", "/tests/", "/test/"],
    "excludePatterns": [
      "**/node_modules/**",
      "**/dist/**",
      "**/.git/**",
      "**/tests/fixtures/**",
      "**/test/fixtures/**"
    ],
    "defaultSeverity": "warning",
    "maxFileSize": 2097152
  }
}
```

#### `fileExtensions`
- **Type:** Array of strings
- **Default:** `[".js", ".cjs", ".mjs", ".ts", ".tsx", ".mts", ".cts", ".jsx"]`
- **Description:** JS/TS file extensions to scan. Other languages are not supported by the current analyzers. Each entry is a dot followed by letters, digits, `_`, `+` or `-`; anything else is ignored.

#### `testFilePatterns`
- **Type:** Array of strings
- **Default:** `[".test.", ".spec.", "__tests__", "/tests/", "/test/"]`
- **Description:** Substrings used to identify test files that analyzers should skip. They are matched against the file path relative to the scanned directory, with a leading `/` and forward slashes (for example `/tests/unit/a.js`), so `/tests/` matches a top-level `tests` directory and the location of the checkout on disk does not matter. A file passed to the CLI directly is always analyzed.

#### `excludePatterns`
- **Type:** Array of glob patterns
- **Default:** excludes dependency, build, VCS, IDE, fixture, and lockfile paths
- **Description:** Files or directories to exclude from scanning. Patterns are matched relative to the scanned directory.

#### `maxFileSize`
- **Type:** Number (bytes)
- **Default:** `2097152` (2 MiB)
- **Description:** Files larger than this are skipped and listed in a warning. Hand-written source files are far below the limit; it keeps generated bundles and binary blobs with a `.js` extension from slowing down or exhausting the scan. Use `0` to disable the limit.

Symbolic links that point outside the scanned directory are never followed.

#### `defaultSeverity`
- **Type:** `"error"`, `"warning"`, or `"info"`
- **Default:** `"warning"`
- **Description:** Default severity for analyzers that do not override it.

### Analyzer Settings

Each analyzer can be configured individually:

```json
{
  "analyzers": {
    "command-exec": {
      "enabled": true,
      "severity": "error",
      "fileExtensions": [".js", ".ts", ".jsx", ".tsx"],
      "testFilePatterns": [".test.", ".spec.", "__tests__"]
    }
  }
}
```

Common analyzer options:
- **`enabled`**: Enable or disable the analyzer.
- **`severity`**: Set default severity for findings emitted by the analyzer.
- **`fileExtensions`**: Override global file extensions for that analyzer.
- **`testFilePatterns`**: Override global test file patterns for that analyzer.

Built-in analyzers:
- `command-exec`
- `token-passthrough`
- `unauthenticated-endpoints`

#### `customAuthPatterns` (`unauthenticated-endpoints` only)
- **Type:** Array of strings
- **Default:** none
- **Description:** Extra names (or parts of names) of your authentication middleware, matched as case-insensitive substrings. A route that uses a matching middleware is treated as protected. The built-in patterns already cover names containing `auth`, `passport`, `jwt`, `bearer`, `token`, `session`, `protect`, `guard`, `verify`, `login`, `signin` and `admin`. Entries are plain text, not regular expressions.

```json
{
  "analyzers": {
    "unauthenticated-endpoints": {
      "customAuthPatterns": ["ensureMember", "requireApiKey"]
    }
  }
}
```

## Examples

### Scan only JavaScript

```json
{
  "global": {
    "fileExtensions": [".js", ".jsx"]
  }
}
```

### Disable one analyzer

```json
{
  "analyzers": {
    "unauthenticated-endpoints": {
      "enabled": false
    }
  }
}
```

### Custom test patterns

```json
{
  "global": {
    "testFilePatterns": [
      ".test.",
      ".spec.",
      "/e2e/",
      "/integration/"
    ]
  }
}
```

### Monorepo excludes

```json
{
  "global": {
    "excludePatterns": [
      "**/node_modules/**",
      "**/dist/**",
      "**/build/**",
      "**/packages/*/lib/**",
      "**/.turbo/**"
    ]
  }
}
```

## Configuration Merging

The linter merges configuration in this order:
1. Load `defaults.json`.
2. Merge `.mcp-lint.json` or the custom config file.
3. Apply the merged settings to analyzers.

Merge rules:
- User config overrides defaults for specified keys.
- Unspecified keys use defaults.
- Arrays are replaced, not merged.
- The legacy flat analyzer format is still supported:

```json
{
  "command-exec": {
    "enabled": false
  }
}
```

## Troubleshooting

### "No files found to scan"
- Check that `global.fileExtensions` includes your JS/TS file extension.
- Check that `global.excludePatterns` is not excluding your source directory.

### "N file(s) were not analyzed"
- `could not be parsed`: the file has a syntax error or uses syntax the parsers do not support.
- `larger than ... bytes`: raise `global.maxFileSize`, or exclude the generated file.
- `could not be read`: check the file permissions.

### "Test files are being scanned"
- Add patterns to `global.testFilePatterns` or analyzer-specific `testFilePatterns`.

### "Non-JS/TS files are not scanned"
- This is expected in the current release. The active analyzers support JavaScript and TypeScript syntax only.
