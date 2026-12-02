// Cyber Genesis open ledger verifier, browser build (E-06; FS-06 §9.1). The Go verifier compiled to WebAssembly:
// the same code as `verifier` on the command line, so both must give the same verdict on every input. It makes no
// network calls; the page hands it the bytes of the published files and it returns a report.
//
//   import { start, verify, fromFileList } from "./verifier.js";
//   await start(wasmBytes);                       // after wasm_exec.js has defined globalThis.Go
//   verify({ mode: "log", path: "log", files, key: "public-key.json" });
//
// Modes: "log" (a C2SP tile log directory), "bundle" (one proof bundle JSON), "vectors" (a conformance vector set).

let ready = null;

export async function start(wasm) {
  if (ready) return ready;
  ready = (async () => {
    if (typeof globalThis.Go !== "function") throw new Error("wasm_exec.js must be loaded first");
    const go = new globalThis.Go();
    const { instance } = await WebAssembly.instantiate(wasm, go.importObject);
    go.run(instance);                                   // registers globalThis.cgVerify and keeps running
    if (typeof globalThis.cgVerify !== "function") throw new Error("verifier did not start");
    return globalThis.cgVerifierVersion;
  })();
  return ready;
}

const b64 = (bytes) => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
};

/** files: {path: Uint8Array | base64 string}; returns the verifier's report object. */
export function verify(req) {
  if (typeof globalThis.cgVerify !== "function") throw new Error("call start() first");
  const files = {};
  for (const [p, v] of Object.entries(req.files)) files[p.replace(/^\.?\//, "")] = typeof v === "string" ? v : b64(v);
  return JSON.parse(globalThis.cgVerify(JSON.stringify({ ...req, files })));
}

/** A FileList from <input type=file webkitdirectory> or drag and drop, as {relative path: bytes}. */
export async function fromFileList(list) {
  const out = {};
  for (const f of Array.from(list)) {
    const rel = f.webkitRelativePath || f.name;
    out[rel] = new Uint8Array(await f.arrayBuffer());
  }
  return out;
}

/** Guess what the user picked: a log directory (has log.json), a single bundle, or a vector set (index.json). */
export function guess(files) {
  const paths = Object.keys(files);
  const vec = paths.find((p) => p.endsWith("index.json") && paths.some((q) => q.includes("/logs/") || q.startsWith("logs/")));
  if (vec) return { mode: "vectors", path: vec.replace(/\/?index\.json$/, "") || "." };
  const log = paths.find((p) => p === "log.json" || p.endsWith("/log.json"));
  if (log) {
    const dir = log.replace(/\/?log\.json$/, "") || ".";
    const key = paths.find((p) => /(^|\/)public-key\.json$/.test(p));
    return { mode: "log", path: dir, key };
  }
  if (paths.length === 1 && paths[0].endsWith(".json")) return { mode: "bundle", path: paths[0] };
  return null;
}
