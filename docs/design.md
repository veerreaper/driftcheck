# Rules and case studies

Create .driftcheck.yml in the scanned root. Ignore entries match relative path prefixes. Levels are error, warning and off.

```yaml
ignore: ["examples/", "tests/"]
environments: [CI, Docker]
severity:
  unused: off
  undocumented: error
rules:
  - id: public-docs
    prefix: PUBLIC_
    require: docs
```

Sources are code, env, docs, Kubernetes, CI and Docker. The scanner groups observations by uppercase key. A warning deducts 3 points and an error 10, down to zero. Missing-example looks for .env.example. Default comparisons use salted digests. The matrix marks the entire row when values disagree. Line numbers for repeated YAML keys are approximate. Extend inspect with a third argument of trusted scanner callbacks receiving file, text and add(source, key, line, value, required).

## Safety

Run on trusted local trees. The scanner skips symlinks, reports supported files above 2 MB as errors, and does not execute project code. Python runs isolated AST parsing. Reports include names and locations. Treat the optional .driftcheck-cache.json as private because it holds content hashes, metadata and default digests. Delete it after changing scanner versions. Secret heuristics are triage only. Files need not be tracked by Git. Keep reports and caches out of commits. Never load an untrusted cache.

## Measurements

On Windows, Node 24.18.0, Python 3.14.6, Intel i7-12650H, run `node benchmarks/run.js /path/to/express /path/to/flask /path/to/commander.js` on the listed checkouts. Single uncached scanner pass, same process, no control for OS file cache. These observations predate the final current-directory entry point adjustment.

|Source commit|ms|Candidate count|
|---|---:|---:|
|expressjs/express 43fca52d28a422c8be48fd489cbd4f2d6152bab6|214|2|
|pallets/flask 49943b5a94413a530761350f04e896f76e8d620e|3207|20|
|tj/commander.js 6d7d1143f1a681dae2116f216cf255212a6208f8|225|22|

These are review candidates, not confirmed defects. An earlier scan flagged Express’s directory-based Node command even though examples/content-negotiation/index.js exists. Flask’s python -m command was another false positive. Commander reads NO_COLOR in lib/command.js and has no root .env.example, a valid observation that does not imply a library needs one. Narrative snippets can refer to files readers create themselves.

In [Echo](https://github.com/veerreaper/echo/commit/b4c098f) a scan identified missing example variables and a PORT override absent from the docs. The linked change adds the template and documents that override. The follow-up scan returned zero findings after recognizing function parameter defaults.
