#!/usr/bin/env node
import {
  readFileSync,
  readdirSync,
  existsSync,
  writeFileSync,
  lstatSync,
} from "node:fs";
import { resolve, basename, relative } from "node:path";
import { pathToFileURL } from "node:url";
import { randomUUID } from "node:crypto";
import { parse } from "yaml";
import { scan, digest } from "./scan.js";
export function inspect(dir, cache = false, plugins = []) {
  const root = resolve(dir);
  const safe = (file) => {
    const full = resolve(root, file);
    if (
      relative(root, full).startsWith("..") ||
      !existsSync(full) ||
      lstatSync(full).isSymbolicLink()
    )
      return "";
    return readFileSync(full, "utf8");
  };
  const cfg = parse(safe(".driftcheck.yml"), { maxAliasCount: 10 }) || {};
  const cached = cache
    ? JSON.parse(safe(".driftcheck-cache.json") || "{}")
    : {};
  const salt = cached.salt || randomUUID();
  const next = { salt, files: {} };
  const rows = [],
    issues = [];
  const report = (rule, row, level = "warning") => {
    const severity = cfg.severity?.[rule] ?? level;
    if (severity !== "off")
      issues.push({
        rule,
        severity: severity === "error" ? "error" : "warning",
        file: row.file,
        line: row.line,
        key: row.key,
      });
  };
  const files = new Set();
  const docs = [];
  function walk(dir) {
    for (const entry of readdirSync(resolve(root, dir), {
      withFileTypes: true,
    })) {
      const file = dir ? dir + "/" + entry.name : entry.name;
      if (
        entry.isSymbolicLink() ||
        [
          ".git",
          "node_modules",
          ".venv",
          "vendor",
          "target",
          "dist",
          "build",
          ".driftcheck.yml",
        ].includes(entry.name) ||
        cfg.ignore?.some((p) => file.startsWith(p))
      )
        continue;
      if (entry.isDirectory()) {
        walk(file);
        continue;
      }
      if (!entry.isFile()) continue;
      files.add(file);
      if (
        !/(\.[cm]?[jt]sx?|\.py|\.go|\.md|\.ya?ml)$|(^|\/)(\.env[^/]*|Dockerfile[^/]*)$/.test(
          file,
        ) &&
        !plugins.length
      )
        continue;
      try {
        if (lstatSync(resolve(root, file)).size > 2000000) throw Error();
        const text = safe(file);
        if (/^readme\.md$/i.test(entry.name)) docs.push({ file, text, dir });
        const hash = digest("v1" + file + "\0" + text);
        const result =
          (!plugins.length && cached.files?.[hash]) ||
          scan(file, text, salt, plugins);
        next.files[hash] = result;
        for (const row of result) rows.push(row);
      } catch {
        report("scan-error", { file, line: 1, key: "-" }, "error");
      }
    }
  }
  walk("");
  if (cache) {
    const path = resolve(root, ".driftcheck-cache.json");
    if (existsSync(path) && lstatSync(path).isSymbolicLink())
      throw Error("Unsafe cache");
    writeFileSync(path, JSON.stringify(next), { mode: 0o600 });
  }
  for (const { file, text, dir } of docs) {
    let shell = false;
    const base = dir ? dir + "/" : "";
    const scripts = files.has(base + "package.json")
      ? JSON.parse(safe(base + "package.json")).scripts || {}
      : {};
    text.split("\n").forEach((line, i) => {
      if (line.startsWith("\x60\x60\x60")) {
        shell = /^(sh|bash|shell|console)\s*$/.test(line.slice(3));
        return;
      }
      if (!shell) return;
      const m = line
        .trim()
        .replace(/^\$ /, "")
        .match(/^(npm run |node |python3? |\.\/)([\w./:-]+)/);
      if (
        m &&
        !(m[2] === "." && m[1] === "node " && files.has(base + "index.js")) &&
        !m[2].startsWith("-") &&
        !(m[1] === "npm run "
          ? Object.hasOwn(scripts, m[2])
          : (m[1] === "node " ? ["", ".js", "/index.js"] : [""]).some(
              (suffix) => files.has(base + m[2].replace(/^\.\//, "") + suffix),
            ))
      )
        report("stale-command", { file, line: i + 1, key: m[2] });
    });
  }
  const groups = Map.groupBy(rows, (r) => r.key);
  for (const [key, group] of groups) {
    const has = (s) => group.some((r) => r.source === s);
    const use = group.find((r) => r.source === "code");
    if (use) {
      if (!has("docs")) report("undocumented", use);
      if (!group.some((r) => basename(r.file) === ".env.example"))
        report("missing-example", use, "error");
      for (const target of cfg.environments ?? [])
        if (!has(target)) report("missing-" + target, use);
    } else if (has("env"))
      report(
        "unused",
        group.find((r) => r.source === "env"),
      );
    for (const row of group)
      if (row.secret && !/^\.env\.local$/.test(basename(row.file)))
        report("possible-secret", row, "error");
    for (const prop of ["type", "default"]) {
      const vals = group.filter((r) => r[prop]);
      if (new Set(vals.map((r) => r[prop])).size > 1)
        report(
          prop + "-conflict",
          vals.find((r) => r[prop] !== vals[0][prop]),
        );
    }
    for (const custom of cfg.rules ?? [])
      if (key.startsWith(custom.prefix) && !has(custom.require))
        report(custom.id, group[0]);
  }
  const score = Math.max(
    0,
    100 - issues.reduce((n, x) => n + (x.severity === "error" ? 10 : 3), 0),
  );
  return { score, issues, rows, example: safe(".env.example") };
}
const escape = (s) =>
  String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
export function render(result, format, dir = ".") {
  const { issues, score, rows, example } = result;
  const summary = issues.length + " findings · " + score + "/100";
  if (format === "fix") {
    const missing = issues.filter((x) => x.rule === "missing-example");
    const dead = issues.filter(
      (x) => x.rule === "unused" && x.file === ".env.example",
    );
    const lines = example.split(/\r?\n/);
    let delta = 0,
      patch = "";
    lines.forEach((line, i) => {
      if (dead.some((x) => x.line === i + 1 && line === x.key + "=")) {
        patch +=
          "@@ -" + (i + 1) + " +" + (i + delta) + ",0 @@\n-" + line + "\n";
        delta--;
      }
    });
    const length = lines.length - Number(!lines.at(-1));
    if (missing.length)
      patch +=
        "@@ -" +
        length +
        ",0 +" +
        (length + delta + 1) +
        "," +
        missing.length +
        " @@\n" +
        missing.map((x) => "+" + x.key + "=\n").join("");
    return patch
      ? "--- " +
          (example ? "a/.env.example" : "/dev/null") +
          "\n+++ b/.env.example\n" +
          patch
      : "";
  }
  if (format === "json")
    return JSON.stringify(
      {
        score,
        issues,
        rows: rows.map(({ default: v, ...r }) => ({ ...r, hasDefault: !!v })),
      },
      null,
      2,
    );
  if (format === "sarif")
    return JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "DriftCheck" } },
          results: issues.map((x) => ({
            ruleId: x.rule,
            level: x.severity,
            message: { text: x.rule + " " + x.key },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: {
                    uri: x.file.split("/").map(encodeURIComponent).join("/"),
                  },
                  region: { startLine: x.line },
                },
              },
            ],
          })),
        },
      ],
    });
  if (format === "markdown")
    return (
      "## DriftCheck · " +
      summary +
      "\n" +
      issues
        .map(
          (x) =>
            "- " +
            escape([x.severity, x.rule, x.key, x.file, x.line].join(" ")),
        )
        .join("\n")
    );
  if (format === "html") {
    const cols = ["code", "env", "Docker", "Kubernetes", "CI", "docs"];
    return (
      "<!doctype html><meta charset=utf-8><title>DriftCheck</title><style>body{background:#101820;color:#eef5ff;font:16px system-ui;padding:4vw}td,th{padding:12px;text-align:center}td{background:#302837;color:#edbaca}.ok{background:#133a35;color:#8df1ba}.bad{background:#682932;color:white}meter{width:240px}</style><h1>DriftCheck</h1><meter max=100 value=" +
      score +
      "></meter> " +
      summary +
      "<table><tr><th>Key</th>" +
      cols.map((c) => "<th>" + c + "</th>").join("") +
      "</tr>" +
      Array.from(
        Map.groupBy(rows, (r) => r.key),
        ([key, list]) =>
          "<tr><th>" +
          escape(key) +
          "</th>" +
          cols
            .map((c) => {
              const item = list.find((r) => r.source === c);
              const conflict = issues.some(
                (x) => x.key === key && x.rule.endsWith("-conflict"),
              );
              return item
                ? "<td class=" +
                    (conflict ? "bad" : "ok") +
                    ' title="' +
                    escape(item.file + ":" + item.line) +
                    '">' +
                    (conflict ? "Conflict" : "Present") +
                    "</td>"
                : "<td>—</td>";
            })
            .join("") +
          "</tr>",
      ).join("") +
      "</table>"
    );
  }
  const tty = process.stdout.isTTY;
  return issues
    .sort((a, b) => a.severity.localeCompare(b.severity))
    .map((x) => {
      const path = x.file.replace(/[\x00-\x1f\x7f]/g, "?") + ":" + x.line;
      const link = tty
        ? "\x1b]8;;" +
          pathToFileURL(resolve(dir, x.file)).href +
          "\x07" +
          path +
          "\x1b]8;;\x07"
        : path;
      return (
        (tty ? (x.severity === "error" ? "\x1b[31m" : "\x1b[33m") : "") +
        x.severity.padEnd(10) +
        (tty ? "\x1b[0m" : "") +
        x.rule.padEnd(24) +
        x.key.padEnd(28) +
        link
      );
    })
    .concat(summary)
    .join("\n");
}
if (import.meta.main) {
  const args = process.argv.slice(2);
  const format = args.includes("fix")
    ? "fix"
    : args.find((a) => a.startsWith("--format="))?.slice(9) || "terminal";
  const dir = args.find((a) => !a.startsWith("-") && a !== "fix") || ".";
  try {
    const result = inspect(dir, args.includes("--cache"));
    process.stdout.write(
      render(result, format, dir) + (format === "fix" ? "" : "\n"),
    );
    if (format !== "fix" && result.issues.some((x) => x.severity === "error"))
      process.exitCode = 1;
  } catch {
    console.error(
      "Scan failed. Check directory permissions, configuration and cache.",
    );
    process.exitCode = 2;
  }
}
