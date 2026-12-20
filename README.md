# runtime-relay-kit

Ephemeral container runtime and remote job relay.

## Overview

Provides a lightweight, stateless container runtime with dual light and browser profiles for isolated automated command execution.

## Container Profiles

- `light`: Go runtime (`runtime-relay`) + CLI utilities (`Dockerfile.light`)
- `browser`: Playwright Chromium + CLI utilities (`Dockerfile.browser`)

## Automation Workflows

- `.github/workflows/publish-runtime.yml` (Publish Runtime): Builds and publishes `ghcr.io/16moseys/runtime-relay-kit:light` and `:browser`
- `.github/workflows/run-task.yml` (Run Task): On-demand dispatch runner

## Local Development

```bash
make test
make build
```
