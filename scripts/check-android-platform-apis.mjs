import fs from "node:fs";
import path from "node:path";

const projectRoot = path.resolve(process.cwd());
const sourceRoots = [
  "app/src/main",
  "core-network/src/main",
  "core-warp/src/main",
  "core-health/src/main",
  "core-storage/src/main",
];

// Android minSdk is 29. These JDK/Android APIs are newer and crash on older devices
// (for example BigInteger.TWO is API 33+ and caused a launch crash on Android 10).
const forbiddenPatterns = [
  { name: "BigInteger.TWO (Android API 33+)", re: /\bBigInteger\s*\.\s*TWO\b/g },
  { name: "BigInteger.sqrt (Android API 33+)", re: /\bBigInteger\s*\.\s*sqrt\b/g },
  { name: "Java 9 collection factories", re: /\b(?:List|Set|Map)\s*\.\s*(?:of|copyOf|entry)\s*\(/g },
  { name: "Java 9 InputStream.readAllBytes/transferTo", re: /\b(?:readAllBytes|transferTo)\s*\(/g },
  { name: "Java 9 Objects.requireNonNullElse", re: /\bObjects\s*\.\s*requireNonNullElse(?:Get)?\s*\(/g },
  { name: "Java 9 ProcessHandle", re: /\bProcessHandle\b/g },
  { name: "Java 9 Matcher.replaceAll(Function)", re: /\breplaceAll\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\)/g },
  { name: "Java 11 Files.readString/writeString", re: /\bFiles\s*\.\s*(?:readString|writeString)\s*\(/g },
  { name: "Java 11 Path.of", re: /\bPath\s*\.\s*of\s*\(/g },
  { name: "Java 11 String.strip", re: /\b(?:String\s*\.\s*)?(?:strip|stripLeading|stripTrailing)\s*\(/g },
  { name: "Java 11 Optional.isEmpty", re: /\bOptional\b[\s\S]{0,80}\.isEmpty\s*\(/g },
  { name: "Java 11 java.net.http", re: /\bjava\.net\.http\b/g },
  { name: "Java 17 HexFormat", re: /\bHexFormat\b/g },
];

function listKotlinAndJavaFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  const result = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      result.push(...listKotlinAndJavaFiles(full));
    } else if (entry.isFile() && /\.(?:kt|java)$/i.test(entry.name)) {
      result.push(full);
    }
  }
  return result.sort();
}

function stripComments(text) {
  const noBlock = text.replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, " "));
  return noBlock.replace(/\/\/[^\n]*/g, (match) => " ".repeat(match.length));
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

const errors = [];
let scannedFiles = 0;

for (const root of sourceRoots) {
  for (const file of listKotlinAndJavaFiles(path.join(projectRoot, root))) {
    const raw = fs.readFileSync(file, "utf8");
    scannedFiles += 1;
    const text = stripComments(raw);
    const rel = path.relative(projectRoot, file).replaceAll("\\", "/");
    for (const { name, re } of forbiddenPatterns) {
      re.lastIndex = 0;
      let match;
      while ((match = re.exec(text)) !== null) {
        errors.push(`${rel}:${lineOf(text, match.index)}: ${name} (minSdk 29)`);
        if (match[0].length === 0) break;
      }
    }
  }
}

if (errors.length > 0) {
  console.error("[check-android-platform-apis] FAIL");
  for (const error of errors) console.error(error);
  process.exit(1);
}

console.log(
  `[check-android-platform-apis] PASS — ${scannedFiles} Kotlin/Java source files checked against minSdk 29 API constraints`,
);
