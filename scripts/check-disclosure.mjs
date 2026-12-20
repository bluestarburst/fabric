import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const restricted = /(?:^|\/)(?:\.env(?:\.|$)|\.npmrc$|\.netrc$|id_rsa|secrets?\/|credentials?\/|managed-secrets\/|.*\.(?:db(?:-shm|-wal)?|sqlite.*|key|pem|pfx|jks|p12|p8|log|har|token|pcap.*|exe|dll|dylib|so|map|zip|tgz|tar|gz)$)/i;
const sensitive = /-----BEGIN (?:\w+ )*PRIVATE KEY-----\s*[A-Za-z0-9+/]{8,}|\b(?:gh[pousr]_|github_pat_|sk_(?:live|test)_|pk_(?:live|test)_|AIza|AKIA)[\w-]{14,}|\beyJ[\w-]{12,}\.[\w-]{10,}\.[\w-]{10,}|https?:\/\/[^/\s:@]+:[^/\s@]+@|(?:\/Users\/|\/home\/|[a-z]:[\\/]+Users[\\/]+)[\w.-]+|(?:token|api[_-]?key|password|secret|assertion)["']?\s*[:=]\s*["'][\w.+/=-]{20,}["']/i;

// Inspect native output without logging decoded text, including unaligned
// Windows wide strings. Inspect unpacked files before signing or archiving.
export function checkArtifact(data) {
  for (const [encoding, offset] of [["latin1", 0], ["utf16le", 0], ["utf16le", 1]]) {
    const text = data.toString(encoding, offset);
    if (sensitive.test(text)) return "personal path or credential";
  }
  return null;
}

export function check(path, data) {
  if (restricted.test(path) || (path.startsWith("config/") && !/^config\/providers\/[\w-]+\.example\.json$/.test(path))) return "private path";
  if (data.includes(0)) return "binary content";
  const text = new TextDecoder("utf-8", { fatal: true }).decode(data);
  if (sensitive.test(text)) return "sensitive literal";
  if (path.startsWith(".github/workflows/") &&
      (/secrets\s*[.[]|pull_request_target|write-all|:\s*write\b/i.test(text) ||
      text.split("\n").some(line => /\buses:/.test(line) && !/@[0-9a-f]{40}\s*$/.test(line)))) return "privileged or unpinned workflow";
  return null;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length > 2) {
    const [flag, ...files] = process.argv.slice(2);
    if (flag !== "--artifacts" || !files.length) throw new Error("Expected --artifacts followed by unpacked file paths");
    for (const [index, file] of files.entries()) {
      const reason = checkArtifact(readFileSync(file));
      if (reason) throw new Error("Blocked artifact " + (index + 1) + ": " + reason + ". Values withheld.");
    }
    console.log("Checked", files.length, "unpacked artifacts.");
    process.exit(0);
  }
  const git = (...args) => execFileSync("git", args, {maxBuffer: 32 * 1024 * 1024});
  const entries = git("ls-files", "--stage", "-z").toString().split("\0").filter(Boolean);
  if (!entries.length) throw new Error("No indexed files");
  const ids = entries.map(entry => {
    const match = /^100(?:644|755) ([0-9a-f]+) 0\t[^\r\n]+$/.exec(entry);
    if (!match) throw new Error("Review link, submodule or unresolved entry");
    return match[1];
  });
  const blobs = execFileSync("git", ["cat-file", "--batch"], {input: ids.join("\n") + "\n", maxBuffer: 32 * 1024 * 1024});
  let offset = 0;
  for (const [i, entry] of entries.entries()) {
    const end = blobs.indexOf(10, offset);
    const [id, type, length] = blobs.toString("ascii", offset, end).split(" ");
    if (id !== ids[i] || type !== "blob") throw new Error("Invalid index object");
    offset = end + 1;
    const reason = check(entry.slice(entry.indexOf("\t")+1), blobs.subarray(offset, offset + Number(length)));
    if (reason) throw new Error("Review index entry " + (i+1) + " (" + reason + "). Values withheld.");
    offset += Number(length) + 1;
  }
  console.log("Checked", entries.length, "indexed files.");
}
