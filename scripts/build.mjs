import { build } from "esbuild";
await build({
  entryPoints: ["src/main.mjs"],
  bundle: true,
  platform: "node",
  target: "node24",
  format: "cjs",
  outfile: "dist/action.cjs",
  legalComments: "none",
  minify: false,
  logLevel: "info",
});
