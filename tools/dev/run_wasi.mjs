// Runs a WASI program with the current folder as its only folder: node run_wasi.mjs PROGRAM [ARGS]
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

const [program, ...args] = process.argv.slice(2);
const wasi = new WASI({
  version: "preview1",
  args: ["icestore-adi", ...args],
  preopens: { ".": process.cwd() },
});
const module = await WebAssembly.compile(await readFile(program));
process.exitCode = wasi.start(await WebAssembly.instantiate(module, wasi.getImportObject()));
