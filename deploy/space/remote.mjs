// Turns a Dockerfile that builds from a local repository root into one that fetches the code at build time from a private GitHub
// repository. Used by build-space.mjs and build-site.mjs, so a Space repository holds only a README.md and a Dockerfile.
//
// The generated Dockerfile starts with a `src` stage that fetches exactly one pinned commit over HTTPS. The token is a build
// secret (the Space's GITHUB_TOKEN secret): it is mounted for that one RUN only, read from /run/secrets/GITHUB_TOKEN, and handed to
// git through environment variables of that single command as an Authorization header. It is never in a URL, an ARG, an ENV, a
// command line or a file in a layer. .git is deleted before the stage ends, so the stage holds the files and nothing else.
// Every `COPY <paths> <dest>` that read the build context now reads /src of that stage.

export const DEFAULT_REPO = "RithikSumbly/ACM_W_Hack_after_hours_personal";
export const SHA_RE = /^[0-9a-f]{40}$/;

/** The `src` stage. `commit` is optional: without it `ARG COMMIT` has no default and the build fails unless one is passed. */
export function srcStage({ repo = DEFAULT_REPO, commit } = {}) {
  if (commit !== undefined && !SHA_RE.test(commit)) throw new Error("commit must be a 40-character lowercase hex SHA");
  if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(repo)) throw new Error("repo must look like owner/name");
  return [
    "# Stage src: the code, fetched at build time from the private repository at one pinned commit. The token is a build secret",
    "# (the Space secret of that name): mounted for this one RUN, never in a URL, an ARG, an ENV or a file that stays in a layer.",
    "FROM ${NODE_IMAGE} AS src",
    "RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*",
    `ARG REPO=${repo}`,
    commit === undefined ? "ARG COMMIT" : `ARG COMMIT=${commit}`,
    "RUN --mount=type=secret,id=GITHUB_TOKEN,mode=0444,required=true \\",
    "    set -eu; \\",
    "    printf '%s' \"$COMMIT\" | grep -Eq '^[0-9a-f]{40}$' || { echo 'COMMIT must be a 40-character lowercase hex SHA' >&2; exit 1; }; \\",
    "    printf '%s' \"$REPO\" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' || { echo 'REPO must look like owner/name' >&2; exit 1; }; \\",
    "    test -s /run/secrets/GITHUB_TOKEN || { echo 'the GITHUB_TOKEN secret is missing or empty' >&2; exit 1; }; \\",
    "    AUTH=\"$(printf 'x-access-token:%s' \"$(cat /run/secrets/GITHUB_TOKEN)\" | base64 | tr -d '\\n')\"; \\",
    "    mkdir /src && cd /src && git init -q . && \\",
    "    GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0=\"Authorization: Basic $AUTH\" \\",
    "      git fetch -q --depth 1 \"https://github.com/${REPO}.git\" \"$COMMIT\" && \\",
    "    git checkout -q --detach FETCH_HEAD && \\",
    "    test \"$(git rev-parse HEAD)\" = \"$COMMIT\" && \\",
    "    rm -rf .git",
    "",
  ].join("\n");
}

const clean = (p) => {
  const q = p.replace(/^\.?\//, "");
  if (q.split("/").includes("..") || q === "") throw new Error(`COPY source escapes the repository: ${p}`);
  return q;
};

/** Rewrites one COPY line that reads the build context; any other line is returned as it is. */
export function rewriteCopy(line) {
  const m = /^(\s*)COPY\s+(.*?)\s*$/i.exec(line);
  if (!m) return line;
  const rest = m[2];
  if (rest.startsWith("[")) throw new Error(`JSON-form COPY is not supported: ${line}`);
  const tokens = rest.split(/\s+/);
  const flags = [];
  while (tokens.length && tokens[0].startsWith("--")) flags.push(tokens.shift());
  if (flags.some((f) => /^--from=/i.test(f))) return line;
  if (tokens.length < 2) throw new Error(`COPY needs a source and a destination: ${line}`);
  const dest = tokens.pop();
  const sources = tokens.map((t) => `/src/${clean(t)}`);
  return `${m[1]}COPY ${[...flags, "--from=src", ...sources, dest].join(" ")}`;
}

/** The remote-build Dockerfile for `text`. Throws on a Dockerfile with no FROM or one that already has a stage named src. */
export function toRemote(text, opts = {}) {
  const lines = text.split("\n");
  const first = lines.findIndex((l) => /^\s*FROM\s/i.test(l));
  if (first < 0) throw new Error("the Dockerfile has no FROM line");
  if (lines.some((l) => /^\s*FROM\s.*\sAS\s+src\s*$/i.test(l))) throw new Error("the Dockerfile already has a stage named src");
  if (lines.some((l) => /GITHUB_TOKEN/.test(l))) throw new Error("the Dockerfile already mentions GITHUB_TOKEN");
  const out = [];
  let cont = false;
  for (let i = 0; i < lines.length; i++) {
    if (i === first) out.push(srcStage(opts));
    const l = lines[i];
    if (cont) { out.push(l); cont = /\\\s*$/.test(l); continue; }
    if (/^\s*COPY\s/i.test(l) && /\\\s*$/.test(l)) throw new Error("a COPY line continued over several lines is not supported");
    out.push(rewriteCopy(l));
    cont = /^\s*RUN\s/i.test(l) && /\\\s*$/.test(l);
  }
  return out.join("\n");
}
