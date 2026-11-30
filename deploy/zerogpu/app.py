"""Mithridate public sandbox, hosted in a Hugging Face ZeroGPU Space (Gradio SDK).

This Space repository holds no product code. At start-up this file fetches one pinned commit of the private repository,
downloads a pinned Node.js, builds the service, the console and the story site, starts the sandbox on a loopback port and
serves everything on 0.0.0.0:7860:

  /story/   the story site (static files)
  /gradio   a one-line status page (the Gradio SDK needs a Gradio app; the sandbox itself is at the root)
  anything else is reverse-proxied to the sandbox on 127.0.0.1

The service runs on CPU. The GPU function below exists only because ZeroGPU wants one at start-up. It is never called.

Environment (all optional except the secret on the real Space):
  GITHUB_TOKEN             a read-only token for the private repository. Taken out of the environment first thing at start-up
                           and used for one git fetch only.
  REPO                     owner/name of the private repository.
  LOCAL_SOURCE_DIR         TEST ONLY: copy the repository from this directory instead of fetching it.
  NODE_BIN                 TEST ONLY: path to a node binary; skips the Node.js download.
  MITHRIDATE_ZERO_PORT     public port (default 7860).
  MITHRIDATE_ZERO_SANDBOX_PORT  internal loopback port of the sandbox (default 7861).
"""
import asyncio
from contextlib import asynccontextmanager
import hashlib
import hmac
import ipaddress
import logging
import mimetypes
import os
import posixpath
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import unquote

COMMIT = "__COMMIT__"
REPO = os.environ.get("REPO", "RithikSumbly/ACM_W_Hack_after_hours_personal")
NODE_VERSION = "v25.2.0"
NODE_URL = f"https://nodejs.org/dist/{NODE_VERSION}/node-{NODE_VERSION}-linux-x64.tar.xz"
NODE_SHA256 = "ad46cf9ac2eb5f78eb8578899bdaa5392fcfc21a7bcd7106174a55c40e61692b"

PUBLIC_PORT = int(os.environ.get("MITHRIDATE_ZERO_PORT", "7860"))
SANDBOX_PORT = int(os.environ.get("MITHRIDATE_ZERO_SANDBOX_PORT", "7861"))
WORK = Path("/tmp")
SRC = WORK / "mithridate"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")

# Vercel serves the console and forwards /v1 here, adding this shared secret (a Space secret here, an environment variable
# there) to every forwarded request. Only a request that carries it may name the visitor's address; anything else keeps the
# address chain as the Space's own front end reports it. Out of the environment at once; never logged or forwarded.
EDGE_SECRET = os.environ.pop("MITHRIDATE_EDGE_SECRET", "").strip()
EDGE_HEADER = "x-mithridate-edge"

import spaces  # noqa: E402  (ZeroGPU: must be imported before anything that touches CUDA; nothing here does)


@spaces.GPU
def _zerogpu_placeholder():
    # Never called. The Mithridate service runs on CPU; ZeroGPU only wants one decorated function at start-up.
    return None


def log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} [zerogpu] {msg}", flush=True)


class State:
    phase = "building"  # building | ready | failed
    step = "starting"
    child = None
    stopping = False


# ---------------------------------------------------------------------------------------------------------------- fetch


def fetch_source(secret: list) -> None:
    """Puts exactly one pinned commit at /tmp/mithridate with no .git. main() took the token out of os.environ before anything
    else started and handed it over in `secret`, a one-item list emptied here, so nothing holds it after this call. The token
    reaches that one git command through environment variables (never a URL, an argument, a log line or a file)."""
    t0 = time.time()
    token = secret.pop() if secret else ""
    if SRC.exists():
        shutil.rmtree(SRC)
    local = os.environ.get("LOCAL_SOURCE_DIR")
    if local:
        del token
        ignore = shutil.ignore_patterns(".git", "node_modules", "dist")
        shutil.copytree(local, SRC, ignore=ignore, symlinks=True)
        # the test copy keeps the worktree's already-built outputs out; everything is installed and built again below
        log(f"fetch: copied {local} (test override) in {time.time() - t0:.1f}s")
        return
    if not SHA_RE.fullmatch(COMMIT):
        raise SystemExit("COMMIT is not a 40-character lowercase hex SHA.")
    if not REPO_RE.fullmatch(REPO):
        raise SystemExit("REPO must look like owner/name.")
    if not token:
        raise SystemExit("The GITHUB_TOKEN secret is missing or empty.")
    import base64

    auth = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    SRC.mkdir(parents=True)
    base_env = {k: v for k, v in os.environ.items() if k != "GITHUB_TOKEN" and not k.startswith("GIT_")}
    base_env["GIT_TERMINAL_PROMPT"] = "0"

    def git(*args, extra=None):
        env = dict(base_env)
        if extra:
            env.update(extra)
        return subprocess.run(["git", *args], cwd=SRC, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    r = git("init", "-q", ".")
    if r.returncode:
        raise SystemExit("git init failed.")
    r = git(
        "fetch", "-q", "--depth", "1", f"https://github.com/{REPO}.git", COMMIT,
        extra={
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {auth}",
        },
    )
    del auth, token
    if r.returncode:
        # git's own message may name the URL but never carries the header; still, show only the first line.
        first = (r.stderr.strip().splitlines() or ["no message"])[0]
        raise SystemExit(f"git fetch failed: {first}")
    r = git("checkout", "-q", "--detach", "FETCH_HEAD")
    if r.returncode:
        raise SystemExit("git checkout failed.")
    head = git("rev-parse", "HEAD").stdout.strip()
    if head != COMMIT:
        raise SystemExit(f"HEAD {head} is not the pinned commit {COMMIT}.")
    shutil.rmtree(SRC / ".git")
    log(f"fetch: commit {COMMIT[:12]} in {time.time() - t0:.1f}s")


# ------------------------------------------------------------------------------------------------------------------ node


def get_node() -> Path:
    override = os.environ.get("NODE_BIN")
    if override:
        p = Path(override).resolve()
        log(f"node: using NODE_BIN {p} (test override)")
        return p.parent
    t0 = time.time()
    d = WORK / "node-download"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    archive = d / "node.tar.xz"
    h = hashlib.sha256()
    with urllib.request.urlopen(NODE_URL, timeout=120) as resp, open(archive, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            out.write(chunk)
    if h.hexdigest() != NODE_SHA256:
        archive.unlink()
        raise SystemExit("The Node.js download does not match the pinned SHA-256. Refusing to extract it.")
    dest = WORK / "node"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir()
    with tarfile.open(archive, "r:xz") as tf:
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dest, filter="data")
        else:
            for m in tf.getmembers():
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    raise SystemExit("Unsafe path in the Node.js archive.")
            tf.extractall(dest)
    archive.unlink()
    bindir = dest / f"node-{NODE_VERSION}-linux-x64" / "bin"
    if not (bindir / "node").exists():
        raise SystemExit("The Node.js archive did not contain bin/node.")
    log(f"node: {NODE_VERSION} verified and extracted in {time.time() - t0:.1f}s")
    return bindir


def node_env(bindir: Path) -> dict:
    keep = ["HOME", "LANG", "LC_ALL", "TMPDIR", "TZ", "SPACE_HOST", "MITHRIDATE_PUBLIC_ORIGIN", "MITHRIDATE_SANDBOX_RESET_HOURS", "MITHRIDATE_SPACE_CYCLE_SECONDS"]
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env["PATH"] = f"{bindir}{os.pathsep}/usr/local/bin:/usr/bin:/bin"
    env.setdefault("HOME", str(WORK))
    env["npm_config_cache"] = str(WORK / "npm-cache")
    env["npm_config_update_notifier"] = "false"
    env["npm_config_fund"] = "false"
    env["npm_config_audit"] = "false"
    return env


def npm(env: dict, sub: str, *args: str) -> None:
    t0 = time.time()
    State.step = f"npm {' '.join(args)} in {sub}"
    r = subprocess.run(["npm", *args], cwd=SRC / sub, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode:
        log("npm output (tail):\n" + "\n".join(r.stdout.splitlines()[-30:]))
        raise SystemExit(f"npm {' '.join(args)} failed in {sub}.")
    log(f"build: npm {' '.join(args)} in {sub}: {time.time() - t0:.1f}s")


def build(env: dict) -> None:
    t0 = time.time()
    npm(env, "transparency", "ci", "--omit=dev", "--ignore-scripts")
    npm(env, "server", "ci", "--omit=dev", "--ignore-scripts")
    npm(env, "engine", "ci", "--omit=dev", "--ignore-scripts")
    npm(env, "console", "ci", "--ignore-scripts")
    npm(env, "console", "run", "build")
    # the story site type-checks and bundles the engine's sources, so the engine's dev dependencies come too
    npm(env, "engine", "ci", "--ignore-scripts")
    npm(env, "site", "ci", "--ignore-scripts")
    npm(env, "site", "run", "build")
    if not (SRC / "site" / "dist" / "index.html").exists():
        raise SystemExit("The story site build produced no index.html.")
    log(f"build: all steps {time.time() - t0:.1f}s")


# ---------------------------------------------------------------------------------------------------------------- sandbox


def sandbox_loop(env: dict) -> None:
    crashes = 0
    while not State.stopping:
        started = time.time()
        args = ["node", "--disable-warning=ExperimentalWarning", "deploy/space/start.mjs", "--port", str(SANDBOX_PORT)]
        p = subprocess.Popen(args, cwd=SRC, env=env, stdin=subprocess.DEVNULL)
        State.child = p
        log(f"sandbox: start.mjs pid {p.pid} on 127.0.0.1:{SANDBOX_PORT}")
        code = p.wait()
        State.child = None
        if State.stopping:
            return
        crashes = 0 if time.time() - started > 120 else crashes + 1
        wait = min(60, 3 * 2 ** max(0, crashes - 1))
        log(f"sandbox: start.mjs exited ({code}); restarting in {wait}s")
        time.sleep(wait)


def startup(secret: list) -> None:
    try:
        State.step = "fetching the code"
        fetch_source(secret)
        State.step = "downloading Node.js"
        bindir = get_node()
        env = node_env(bindir)
        build(env)
        threading.Thread(target=sandbox_loop, args=(env,), daemon=True).start()
        State.phase = "ready"
    except SystemExit as e:
        log(f"start-up failed: {e}")
        State.phase = "failed"
        os._exit(1)
    except Exception as e:  # noqa: BLE001
        log(f"start-up failed: {type(e).__name__}: {e}")
        State.phase = "failed"
        os._exit(1)


def stop_child() -> None:
    State.stopping = True
    p = State.child
    if p is not None and p.poll() is None:
        try:
            os.kill(p.pid, signal.SIGINT)
            p.wait(timeout=45)
        except Exception:  # noqa: BLE001
            try:
                os.kill(p.pid, signal.SIGKILL)
            except Exception:  # noqa: BLE001
                pass


# ------------------------------------------------------------------------------------------------------------------ web

import gradio as gr  # noqa: E402
import httpx  # noqa: E402
import uvicorn  # noqa: E402
from fastapi import FastAPI, Request  # noqa: E402
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse  # noqa: E402

@asynccontextmanager
async def lifespan(_app):
    # Runs after the ZeroGPU middleware has sent its start-up report (a failed report fails the start-up before this line).
    log("web: started" + ("; ZeroGPU start-up report sent" if ZEROGPU else ""))
    yield
    await asyncio.get_running_loop().run_in_executor(None, stop_child)
    if _client is not None:
        await _client.aclose()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

STORY_DIR = SRC / "site" / "dist"
BASE_HEADERS = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
TYPES = {
    ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".woff2": "font/woff2", ".wasm": "application/wasm",
    ".txt": "text/plain; charset=utf-8", ".jsonl": "application/x-ndjson; charset=utf-8", ".md": "text/markdown; charset=utf-8",
    ".yml": "text/yaml; charset=utf-8", ".yaml": "text/yaml; charset=utf-8",
}

STARTING_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="5"><title>Mithridate is starting</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:20vh auto;padding:0 1rem;color:#222}</style></head>
<body><h1>Mithridate is starting</h1><p>The public sandbox is %s. This page refreshes itself every five seconds. It takes a few minutes after a restart or a reset.</p></body></html>"""


def starting_response() -> Response:
    what = "being built" if State.phase == "building" else "starting up"
    return HTMLResponse(STARTING_PAGE % what, status_code=503, headers={"Retry-After": "5", "Cache-Control": "no-store", **BASE_HEADERS})


def resolve_story_file(raw_path: str):
    try:
        p = unquote(raw_path)
    except Exception:  # noqa: BLE001
        return None
    if "\0" in p or "\\" in p:
        return None
    p = posixpath.normpath(p) + ("/" if p.endswith("/") and p != "/" else "")
    if not p.startswith("/"):
        return None
    if p.endswith("/"):
        p += "index.html"
    try:
        root = STORY_DIR.resolve(strict=True)
        real = root.joinpath(*[s for s in p.split("/") if s]).resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if real != root and root not in real.parents:
        return None
    return real if real.is_file() else None


def _not_found() -> Response:
    return PlainTextResponse("Not found\n", status_code=404, headers={"Cache-Control": "no-store", **BASE_HEADERS})


@app.api_route("/story", methods=["GET", "HEAD"])
async def story_redirect():
    return RedirectResponse("/story/", status_code=308)


@app.api_route("/story/{rest:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def story(rest: str, request: Request):
    if request.method not in ("GET", "HEAD"):
        return PlainTextResponse("Method not allowed\n", status_code=405, headers={"Allow": "GET, HEAD", **BASE_HEADERS})
    # the raw path, so an encoded separator or dot-dot is judged as the visitor wrote it
    raw = request.scope.get("raw_path", request.url.path.encode()).decode("latin-1").split("?")[0]
    sub = raw[len("/story"):] if raw.startswith("/story") else raw
    if not sub.startswith("/"):
        return _not_found()
    if not STORY_DIR.exists():
        return starting_response()
    f = resolve_story_file(sub)
    if f is None:
        return _not_found()
    name = f.name
    is_index = name == "index.html"
    hashed = not is_index and ("/assets/" in str(f) or re.search(r"[.-][A-Za-z0-9_-]{8,}\.[a-z0-9]+$", name) is not None)
    cache = "no-cache" if is_index else ("public, max-age=31536000, immutable" if hashed else "public, max-age=3600")
    ctype = TYPES.get(f.suffix.lower()) or mimetypes.guess_type(name)[0] or "application/octet-stream"
    return FileResponse(f, media_type=ctype, headers={"Cache-Control": cache, **BASE_HEADERS})


@app.api_route("/gradio", methods=["GET", "HEAD"])
async def gradio_redirect():
    return RedirectResponse("/gradio/", status_code=308)


# Gradio: the SDK needs one; it only says where the sandbox is.
_status = gr.Blocks(title="Mithridate")
with _status:
    gr.Markdown("The Mithridate public sandbox is at the root of this address. The story site is at /story/.")
# ssr_mode=False: no Gradio Node.js render server (it would take a loopback port and memory for a one-line page).
app = gr.mount_gradio_app(app, _status, path="/gradio", ssr_mode=False)


def zerogpu_middleware(web) -> bool:
    """ZeroGPU sends its start-up report from its ASGI middleware when the app starts; the spaces package adds that middleware
    inside gr.mount_gradio_app. This makes sure it is there, so the report goes out within seconds of the process start."""
    zero = getattr(spaces, "zero", None)
    if zero is None or not zero.zerogpu_mode_enabled():
        return False
    if not any(m.cls is zero.ZeroGPUMiddleware for m in web.user_middleware):
        web.add_middleware(zero.ZeroGPUMiddleware)
        log("zerogpu: start-up middleware added")
    return True


ZEROGPU = zerogpu_middleware(app)

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "trailers", "transfer-encoding", "upgrade"}
_client = None


def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{SANDBOX_PORT}", follow_redirects=False,
            timeout=httpx.Timeout(connect=3.0, read=None, write=60.0, pool=10.0),
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=20),
        )
    return _client


def hop_names(headers) -> set:
    names = set(HOP)
    for v in headers.getlist("connection"):
        names.update(t.strip().lower() for t in v.split(",") if t.strip())
    return names


@app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def proxy(path: str, request: Request):
    if State.phase != "ready":
        return starting_response()
    drop = hop_names(request.headers)
    fwd = [(k, v) for k, v in request.headers.items() if k.lower() not in drop and k.lower() not in ("x-forwarded-proto", "x-forwarded-for", "content-length", EDGE_HEADER)]
    peer = request.client.host if request.client else ""
    visitor = edge_visitor(request.headers)
    if visitor:
        # through Vercel: the visitor Vercel saw, then the Space's front end (trusted by the service as a private address)
        chain = [visitor] + ([peer] if peer else [])
    else:
        prior = [s.strip() for v in request.headers.getlist("x-forwarded-for") for s in v.split(",") if s.strip()]
        chain = prior + ([peer] if peer else [])
    fwd.append(("x-forwarded-for", ", ".join(chain)))
    fwd.append(("x-forwarded-proto", "https"))
    has_body = request.method not in ("GET", "HEAD", "OPTIONS") or "content-length" in request.headers or "transfer-encoding" in request.headers
    if "content-length" in request.headers and has_body:
        fwd.append(("content-length", request.headers["content-length"]))
    raw = request.scope.get("raw_path", request.url.path.encode()).decode("latin-1")
    qs = request.scope.get("query_string", b"").decode("latin-1")
    url = raw + (f"?{qs}" if qs else "")
    try:
        upstream_req = client().build_request(request.method, url, headers=fwd, content=request.stream() if has_body else None)
        upstream = await client().send(upstream_req, stream=True)
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.RemoteProtocolError):
        return starting_response()
    out = [(k, v) for k, v in upstream.headers.raw if k.decode("latin-1").lower() not in hop_names_from(upstream)]

    async def body():
        try:
            async for chunk in upstream.aiter_raw():
                yield chunk
        finally:
            await upstream.aclose()

    resp = StreamingResponse(body(), status_code=upstream.status_code)
    resp.raw_headers = [(k.lower(), v) for k, v in out]
    if request.method == "HEAD":
        await upstream.aclose()
        resp = Response(status_code=upstream.status_code)
        resp.raw_headers = [(k.lower(), v) for k, v in out]
    return resp


def first_ip(value):
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.split(",")[0].strip()))
    except ValueError:
        return None


class Edge:
    reported = False


def edge_visitor(headers):
    """The visitor's address as Vercel saw it, only for a request that carries the shared secret. Vercel overwrites
    X-Forwarded-For with the visitor's address (a client cannot set it), sends the same address in x-vercel-forwarded-for and
    x-real-ip, and the Space's front end appends its own peer after that."""
    given = headers.get(EDGE_HEADER)
    if not given or len(EDGE_SECRET) < 32 or not hmac.compare_digest(given.encode("utf-8", "replace"), EDGE_SECRET.encode("utf-8")):
        return None
    vff = first_ip(headers.get("x-vercel-forwarded-for"))
    xff = first_ip(",".join(headers.getlist("x-forwarded-for")))
    xri = first_ip(headers.get("x-real-ip"))
    if not Edge.reported:
        Edge.reported = True
        n = sum(1 for v in headers.getlist("x-forwarded-for") for s in v.split(",") if s.strip())
        found = [x for x in (vff, xff, xri) if x]
        log(f"edge: first request through Vercel; x-vercel-forwarded-for {'yes' if vff else 'no'}, x-real-ip {'yes' if xri else 'no'}, "
            f"x-forwarded-for entries {n}, the addresses agree: {len(set(found)) == 1}")
    return vff or xff or xri


def hop_names_from(upstream: httpx.Response) -> set:
    names = set(HOP)
    for v in upstream.headers.get_list("connection"):
        names.update(t.strip().lower() for t in v.split(",") if t.strip())
    return names


def main() -> None:
    log(f"start: public port {PUBLIC_PORT}, sandbox port {SANDBOX_PORT}")
    # The token leaves the environment before anything else starts; only fetch_source sees it, through a holder it empties.
    secret = [os.environ.pop("GITHUB_TOKEN", "")]
    assert "GITHUB_TOKEN" not in os.environ
    # The web server starts at once so ZeroGPU gets its start-up report; the fetch and the build run in the background and
    # the address shows the starting page until the sandbox is up.
    threading.Thread(target=startup, args=(secret,), daemon=True).start()
    del secret
    uvicorn.run(app, host="0.0.0.0", port=PUBLIC_PORT, proxy_headers=False, log_level="warning", timeout_graceful_shutdown=50)


if __name__ == "__main__":
    main()
