import { inspect } from "../server.js";
import { cpus } from "node:os";
console.log(cpus()[0].model, process.platform, process.version);
for (const dir of process.argv.slice(2)) {
  const t = performance.now();
  const report = inspect(dir);
  console.log(
    dir,
    Math.round(performance.now() - t),
    "ms",
    report.rows.length,
    "observations",
    report.issues.length,
    "candidates",
  );
}
