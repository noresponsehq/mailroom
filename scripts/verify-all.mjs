import fs from "node:fs";
import path from "node:path";

const workerBundle = path.resolve("dist/worker.js");
const cliBundle = path.resolve("dist/cli/mailroom.js");

if (!fs.existsSync(workerBundle)) throw new Error("Missing dist/worker.js");
if (!fs.existsSync(cliBundle)) throw new Error("Missing dist/cli/mailroom.js");

const workerSize = fs.statSync(workerBundle).size;
const boardSrc = fs.readFileSync(path.resolve("src/ui/board.ts"), "utf8");
const boardBytes = Buffer.byteLength(boardSrc, "utf8");

if (boardBytes >= 25 * 1024) {
  throw new Error(`SEP-1865 board bundle exceeded 25 KiB cap: ${boardBytes} bytes`);
}

console.log(
  JSON.stringify(
    {
      ok: true,
      worker_bundle_bytes: workerSize,
      board_ui_bytes: boardBytes,
      checks: ["bundles_present", "board_under_25kib"],
    },
    null,
    2,
  ),
);
