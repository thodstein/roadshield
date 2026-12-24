import fs from "node:fs";
import path from "node:path";

const workflowsDir = path.resolve(process.cwd(), ".github", "workflows");

function listWorkflowFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /\.ya?ml$/i.test(entry.name))
    .map((entry) => path.join(dir, entry.name))
    .sort();
}

function stripComment(value) {
  const trimmed = value.trim().replace(/^["']|["']$/g, "");
  return trimmed;
}

const files = listWorkflowFiles(workflowsDir);
const errors = [];
let checked = 0;

for (const file of files) {
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
  lines.forEach((line, index) => {
    const match = line.match(/^\s*(?:-\s*)?uses:\s*(\S.*)$/);
    if (!match) return;
    const raw = match[1].trim().replace(/\s+#.*$/, "");
    const value = stripComment(raw);
    if (!value) return;
    if (value.startsWith("./")) return;
    checked += 1;
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}$/.test(value)) {
      const rel = path.relative(process.cwd(), file);
      errors.push(`${rel}:${index + 1}: action is not pinned to a 40-hex commit SHA: ${value}`);
    }
  });
}

if (errors.length > 0) {
  console.error("[check-actions-pinned] FAIL");
  for (const error of errors) console.error(error);
  process.exit(1);
}

console.log(
  `[check-actions-pinned] PASS — ${files.length} workflow files, ${checked} external actions pinned to commit SHA`,
);
