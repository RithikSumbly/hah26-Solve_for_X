// node --test deploy/space/remote.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { rewriteCopy, srcStage, toRemote } from "./remote.mjs";

const SHA = "0123456789abcdef0123456789abcdef01234567";
const real = fs.readFileSync(fileURLToPath(new URL("./Dockerfile", import.meta.url)), "utf8");

test("single and multi-source COPY lines read from the src stage", () => {
  assert.equal(rewriteCopy("COPY data/rules data/rules"), "COPY --from=src /src/data/rules data/rules");
  assert.equal(
    rewriteCopy("COPY transparency/package.json transparency/package-lock.json transparency/"),
    "COPY --from=src /src/transparency/package.json /src/transparency/package-lock.json transparency/",
  );
  assert.equal(rewriteCopy("COPY ./console/ console/"), "COPY --from=src /src/console/ console/");
  assert.equal(rewriteCopy("COPY --chown=1000:1000 a b c/"), "COPY --chown=1000:1000 --from=src /src/a /src/b c/");
});

test("COPY --from lines and other lines are kept", () => {
  const l = "COPY --from=build /app/console/dist console/dist";
  assert.equal(rewriteCopy(l), l);
  assert.equal(rewriteCopy("RUN cd console && npm run build"), "RUN cd console && npm run build");
  assert.equal(rewriteCopy("# COPY a b"), "# COPY a b");
});

test("bad COPY lines are refused", () => {
  assert.throws(() => rewriteCopy("COPY ../secret x/"));
  assert.throws(() => rewriteCopy("COPY a/../../b x/"));
  assert.throws(() => rewriteCopy('COPY ["a", "b"]'));
  assert.throws(() => rewriteCopy("COPY onlyone"));
});

test("the real Dockerfile: src stage first, every context COPY rewritten", () => {
  const out = toRemote(real, { commit: SHA });
  const lines = out.split("\n");
  const froms = lines.filter((l) => /^FROM /.test(l));
  assert.deepEqual(froms, ["FROM ${NODE_IMAGE} AS src", "FROM ${NODE_IMAGE} AS build", "FROM ${NODE_IMAGE}"]);
  assert.ok(lines.indexOf("ARG NODE_IMAGE=node:25-slim") < lines.indexOf(froms[0]));
  const copies = lines.filter((l) => /^COPY /.test(l));
  assert.ok(copies.length > 10);
  for (const c of copies) assert.match(c, /^COPY (--from=build |--from=src \/src\/)/);
  const before = real.split("\n").filter((l) => /^COPY --from=build/.test(l));
  for (const b of before) assert.ok(lines.includes(b));
  assert.ok(lines.includes(`ARG COMMIT=${SHA}`));
});

test("COMMIT has no default unless given, and must be a SHA", () => {
  assert.ok(srcStage().split("\n").includes("ARG COMMIT"));
  for (const bad of ["abc", SHA.toUpperCase(), SHA + "0", "main", `${SHA}; rm -rf /`]) assert.throws(() => srcStage({ commit: bad }));
  assert.throws(() => srcStage({ repo: "a/b; rm -rf /" }));
  assert.ok(srcStage().includes("^[0-9a-f]{40}$"));
});

test("the token is mounted as a secret and never appears in a URL, ARG, ENV, label or on its own in a line", () => {
  for (const out of [toRemote(real, { commit: SHA }), srcStage()]) {
    const lines = out.split("\n");
    assert.match(out, /RUN --mount=type=secret,id=GITHUB_TOKEN,mode=0444,required=true/);
    for (const l of lines.filter((x) => /GITHUB_TOKEN/.test(x))) {
      assert.doesNotMatch(l, /^\s*(ARG|ENV|LABEL|ADD|COPY)\b/);
      assert.doesNotMatch(l, /https?:\/\//);
      assert.match(l, /--mount=type=secret|\/run\/secrets\/GITHUB_TOKEN/);
    }
    assert.doesNotMatch(out, /https?:\/\/[^\s"']*@/, "no credentials in a URL");
    assert.doesNotMatch(out, /set -x|GIT_CURL_VERBOSE|GIT_TRACE|--verbose/);
    assert.doesNotMatch(out, /(^|\s)ENV[^\n]*(TOKEN|AUTH)/);
    assert.doesNotMatch(out, /ARG[^\n]*(TOKEN|AUTH)/);
    assert.match(out, /http\.extraHeader/);
    assert.match(out, /rm -rf \.git/);
    assert.match(out, /git fetch -q --depth 1/);
    // the secret is read only inside the one mounted RUN
    const run = out.slice(out.indexOf("RUN --mount"));
    assert.equal((out.match(/\/run\/secrets\/GITHUB_TOKEN/g) ?? []).length, 2);
    assert.ok(run.indexOf("/run/secrets") > 0);
  }
});

test("a Dockerfile that already mentions the token, has a src stage, or has no FROM is refused", () => {
  assert.throws(() => toRemote("FROM x\nENV GITHUB_TOKEN=1\n"));
  assert.throws(() => toRemote("FROM x AS src\nCOPY a b\n"));
  assert.throws(() => toRemote("COPY a b\n"));
  assert.throws(() => toRemote("FROM x\nCOPY a \\\n b c\n"));
});

test("COPY-looking text inside a RUN continuation is left alone", () => {
  const out = toRemote("FROM x\nRUN echo a && \\\n  COPY not a copy\nCOPY a b\n");
  assert.match(out, /^  COPY not a copy$/m);
  assert.match(out, /^COPY --from=src \/src\/a b$/m);
});
