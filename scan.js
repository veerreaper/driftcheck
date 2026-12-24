import ts from "typescript";
import { parseAllDocuments } from "yaml";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
export const digest = (s) => createHash("sha256").update(s).digest("hex");
const python = String.raw`import ast,sys,json
tree=ast.parse(sys.stdin.buffer.read())
for node in ast.walk(tree):
 if isinstance(node,ast.Call) and ast.unparse(node.func) in ('os.getenv','os.environ.get','getenv','environ.get') and node.args:
  k=node.args[0]
  if isinstance(k,ast.Constant):print(json.dumps([k.value,node.lineno,False]))
 if isinstance(node,ast.Subscript) and ast.unparse(node.value) in ('os.environ','environ') and isinstance(node.slice,ast.Constant):
  print(json.dumps([node.slice.value,node.lineno,True]))`;
export function scan(file, text, salt, plugins = []) {
  const rows = [],
    lines = text.split(/\r?\n/);
  const add = (source, key, line, value = null, required = false) => {
    if (typeof key !== "string" || !/^[A-Z_][A-Z_0-9]*$/.test(key)) return;
    let v = String(value ?? "")
      .trim()
      .replace(/^(['"])(.*)\1$/, "$2");
    if (/^\$/.test(v)) v = "";
    const secret =
      /(TOKEN|PASSWORD|SECRET|API_KEY|PRIVATE_KEY)/.test(key) &&
      v.length >= 12 &&
      !/^(example|dummy|placeholder|your_|replace|x+$)/i.test(v);
    const type = !v
      ? null
      : /^(true|false)$/i.test(v)
        ? "boolean"
        : Number.isFinite(Number(v))
          ? "number"
          : "string";
    rows.push({
      key,
      source,
      file,
      line,
      kind: source === "code" ? "usage" : "declaration",
      default: v && !secret ? digest(salt + v) : null,
      type,
      required,
      secret,
    });
  };
  if (/\.[cm]?[jt]sx?$/.test(file)) {
    const tree = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    const envNames = new Set(["process.env", "import.meta.env"]);
    function visit(n) {
      if (
        (ts.isVariableDeclaration(n) || ts.isParameter(n)) &&
        ts.isIdentifier(n.name) &&
        n.initializer?.getText(tree) === "process.env"
      )
        envNames.add(n.name.text);
      if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
        if (
          envNames.has(n.expression.getText(tree)) &&
          !(
            ts.isBinaryExpression(n.parent) &&
            n.parent.left === n &&
            n.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
          )
        ) {
          const k = ts.isPropertyAccessExpression(n)
            ? n.name.text
            : ts.isStringLiteral(n.argumentExpression)
              ? n.argumentExpression.text
              : null;
          const parent = n.parent;
          const fallback =
            ts.isBinaryExpression(parent) &&
            ["??", "||"].includes(parent.operatorToken.getText(tree)) &&
            ts.isLiteralExpression(parent.right)
              ? parent.right.text
              : null;
          add(
            "code",
            k,
            tree.getLineAndCharacterOfPosition(n.getStart(tree)).line + 1,
            fallback,
          );
        }
      }
      if (
        (ts.isVariableDeclaration(n) || ts.isParameter(n)) &&
        ts.isObjectBindingPattern(n.name) &&
        n.initializer?.getText(tree) === "process.env"
      )
        for (const item of n.name.elements)
          add(
            "code",
            (item.propertyName ?? item.name).getText(tree),
            tree.getLineAndCharacterOfPosition(item.getStart(tree)).line + 1,
          );
      ts.forEachChild(n, visit);
    }
    visit(tree);
  } else if (file.endsWith(".py") && /environ|getenv/.test(text)) {
    const result = spawnSync(
      process.platform === "win32" ? "python.exe" : "python3",
      ["-I", "-c", python],
      { input: text, encoding: "utf8", timeout: 5000, windowsHide: true },
    );
    if (result.status !== 0)
      throw Error("Python AST unavailable or invalid Python");
    for (const row of result.stdout.trim().split("\n").filter(Boolean)) {
      const [key, line, required] = JSON.parse(row);
      add("code", key, line, null, required);
    }
  } else if (/\.ya?ml$/.test(file)) {
    const source = file.includes(".github/workflows/")
      ? "CI"
      : /compose/.test(file)
        ? "Docker"
        : "Kubernetes";
    function walk(obj) {
      if (!obj || typeof obj !== "object") return;
      for (const [k, v] of Object.entries(obj)) {
        if (
          ["env", "environment", "stringData", "data"].includes(k) &&
          v &&
          typeof v === "object"
        ) {
          const entries = Array.isArray(v)
            ? v.map((x) =>
                typeof x === "string" ? x.split(/=(.*)/) : [x?.name, x?.value],
              )
            : Object.entries(v);
          for (const [key, value] of entries)
            add(
              source,
              key,
              Math.max(1, lines.findIndex((l) => l.includes(key)) + 1),
              value,
            );
        } else walk(v);
      }
    }
    for (const doc of parseAllDocuments(text)) {
      if (doc.errors.length) throw Error("Invalid YAML");
      const obj = doc.toJS({ maxAliasCount: 20 });
      if (source !== "Kubernetes" || obj?.kind) walk(obj);
    }
  } else
    lines.forEach((l, i) => {
      const n = i + 1;
      if (file.endsWith(".go")) {
        for (const m of l
          .split("//")[0]
          .matchAll(/os\.(?:Getenv|LookupEnv)\(\s*"(\w+)"/g))
          add("code", m[1], n);
      } else if (/(^|\/)\.env/.test(file)) {
        const m = l.match(/^\s*(?:export\s+)?(\w+)\s*=\s*(.*)/);
        if (m) add("env", m[1], n, m[2]);
      } else if (file.includes("Dockerfile")) {
        const m = l.match(/^\s*(?:ENV|ARG)\s+(\w+)(?:=|\s+)?(.*)/i);
        if (m) add("Docker", m[1], n, m[2]);
      } else if (file.endsWith(".md")) {
        for (const m of l.matchAll(
          /\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b|(?<=\x60)[A-Z][A-Z0-9]+(?=\x60)/g,
        ))
          add("docs", m[0], n);
      }
    });
  for (const fn of plugins) fn(file, text, add);
  return rows;
}
