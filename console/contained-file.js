// The contained list kept on this server, so a restart while the console cannot be reached still knows who is contained
// (contain.js, option `file`). The file holds the console's own signed answer and nothing else: tags and end times, no user id.
// It is used only when it belongs to this process's user, nobody else can open it, and the signature is the console's.
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { rename, rm, writeFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";

const MAX_BYTES = 4 * 1024 * 1024;

/** { text, sig }, or null when there is no file yet. Throws with a plain reason when there is one that must not be used. */
export function readSigned(file) {
  let fd;
  try { fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)); }
  catch (e) { if (e?.code === "ENOENT") return null; throw new Error(e?.code === "ELOOP" ? "it is a link" : `it cannot be opened (${e?.code ?? "unknown error"})`); }
  try {
    const s = fstatSync(fd);
    if (!s.isFile()) throw new Error("it is not a file");
    if (typeof process.getuid === "function" && (s.uid !== process.getuid() || (s.mode & 0o077) !== 0)) throw new Error("other users of this server can reach it: it must belong to the user the app runs as, with mode 600");
    if (s.size > MAX_BYTES) throw new Error("it is too large");
    let v = null;
    try { v = JSON.parse(readFileSync(fd, "utf8")); } catch { /* said below */ }
    if (v?.v !== 1 || typeof v.text !== "string" || typeof v.sig !== "string") throw new Error("it is damaged");
    return { text: v.text, sig: v.sig };
  } finally { closeSync(fd); }
}
/** replaced in one step, so a reader sees the old list or the new one, never half of one. */
export async function writeSigned(file, { text, sig }) {
  const part = `${file}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    await writeFile(part, JSON.stringify({ v: 1, sig, text }), { mode: 0o600, flag: "wx" });
    await rename(part, file);
  } catch (e) { await rm(part, { force: true }).catch(() => {}); throw e; }
}
