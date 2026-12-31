import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const read = file => readFile(new URL("../" + file, import.meta.url), "utf8");
const { version } = JSON.parse(await read("package.json"));
assert.match(version, /^\d+\.\d+\.\d+(?:-[a-z0-9.]+)?$/i);
const readme = await read("README.md");
const site = await read("launch-site/src/main.jsx");
const repo = "https://github.com/sulabhdubey/rta-smriti-brain";
const home = "https://sulabhdubey.github.io/rta-smriti-brain/";
const destinations = {
  release: repo + "/releases/tag/v" + version,
  homepage: home,
  evidence: home + "evidence-demo/",
  discussion: repo + "/discussions",
  coverage: "https://www.youtube.com/watch?v=AWzzmrCPe-A&t=1350s",
};

for (const [label, url] of Object.entries(destinations)) {
  assert.ok(readme.includes("](" + url + ")"), "Missing README link: " + label);
}
assert.ok(site.includes("/releases/tag/v" + version + "`"), "Site release version differs");
assert.ok(site.includes(destinations.coverage), "Missing coverage video");
assert.ok(site.includes('href="./evidence-demo/"'), "Missing evidence demo");
assert.ok((await read("docs/VERIFIED_OPERATIONAL_CONTINUITY.md")).includes("resume --preview"));

// Only check fixed public destinations, not arbitrary URLs embedded in a pull request.
if (process.argv.includes("--live")) {
  for (const [label, url] of Object.entries(destinations)) {
    try {
      const result = await fetch(url, {
        method: "GET", redirect: "manual", signal: AbortSignal.timeout(12000),
      });
      await result.body?.cancel();
      console.log(label, result.status);
      if (!result.ok) process.exitCode = 1;
    } catch {
      console.error(label, "unverified: network request failed");
      process.exitCode = 1;
    }
  }
} else {
  console.log("Primary links present and release aligned (offline).");
}
