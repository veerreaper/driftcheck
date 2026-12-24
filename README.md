# DriftCheck

![driftcheck local demo](docs/demo.gif)


[![CI](https://github.com/veerreaper/driftcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/veerreaper/driftcheck/actions/workflows/ci.yml)

Check configuration and README examples against source code before a change ships.

A new setting can land without an example. Deployment manifests and docs may disagree about defaults. Stale startup instructions then make those differences harder to debug.

## Quickstart

Use Node 24, npm and Python 3.10+ on PATH. Run from a checkout.

```sh
npm ci
npm test
node server.js fixtures/broken --format=html > report.html
node server.js fix fixtures/broken
```

The broken fixture intentionally returns exit 1. In CI run `node path/to/driftcheck/server.js . --format=sarif > drift.sarif` after installing dependencies in the separate tool checkout. An error finding returns 1, a fatal scan failure 2 and warnings alone 0. Other formats include json, markdown and the default terminal. Add --cache only on trusted local checkouts.

```mermaid
flowchart LR
 Files --> Parsers --> Observations --> Rules
 Rules --> Reports
 Rules --> Patch
```

## Design and evidence

Read [the rule guide and case studies](docs/design.md). The tool parses source and inspects command references without running README instructions. This trades runtime certainty for a read-only scan. Patches only propose changes to blank placeholders. Review them manually. Seven tests cover scanner behavior, reports, cache invalidation and patches.

Go, Markdown and Dockerfile parsing are heuristic. Dynamic keys, aliases across scopes, unusual shell syntax, and generated files need manual review. A clean score does not establish that a project is configured correctly. Planned improvements include scope resolution and a native Go parser.
