#!/usr/bin/python3 -I
"""Serve Plasm's Qwen4 engine behind the engine contract's UNIX socket (dbnode-llama.service, Plasm images).

Plasm (qwen4_kfd, serve build) is a static program that drives the GPU through /dev/kfd. It loads the model,
prints READY, reads one request on stdin (u32 prompt token count, u32 most new tokens, the prompt token ids), runs
greedy decoding with its MTP=3 speculation, prints one "T:<16 hex digits>" line per emitted token and exits. It
has no HTTP server and no tokenizer interface. This script gives the agent the two routes of the contract on the
socket, exactly as llama-server answers them:

  GET  /health          200 when the loaded model waits for its request; 503 while it loads and after its job.
  POST /v1/completions  the contract's one request (model, prompt, max_tokens, temperature 0, seed,
                        cache_prompt false, stream false). The prompt is the text the chat client rendered
                        (ChatML); llama-tokenize from the image's pinned llama.cpp turns it into token ids with
                        llama-server's rules (special tokens parsed, no BOS for this model), and the reply ids are
                        decoded with the model's own vocabulary (byte-level BPE; control tokens give no text).

One process serves one job: the agent restarts the unit after every job (budget 1), and this script answers 503
to a second request. Plasm's context is a fixed 2,048 positions for prompt and reply, less one speculative
verify step (MTP_K + 1 = 4 positions). A prompt that leaves no room fails with HTTP 400 and a clear message;
a reply is cut at the end of the context, as llama-server stops at its context size (finish_reason "length").

  plasm-engine.py --socket PATH --model-id ID --vocab GGUF --tokenizer PATH --context N -- PLASM [ARGS...]
"""
import json
import os
import signal
import socketserver
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

# One MTP=3 verify step writes MTP_K + 1 positions past the last emitted token (Plasm SERVE_MAX_TOTAL).
VERIFY_RESERVE = 4
BODY_LIMIT = 1 << 20
FIELDS = {"model", "prompt", "max_tokens", "temperature", "seed", "cache_prompt", "stream"}
GGUF_TYPES = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}
TOKEN_NORMAL = 1


def parse(argv):
    opts, i = {}, 0
    while i < len(argv) and argv[i] != "--":
        if argv[i] not in ("--socket", "--model-id", "--vocab", "--tokenizer", "--context") or i + 1 >= len(argv):
            raise SystemExit(__doc__)
        opts[argv[i][2:]] = argv[i + 1]
        i += 2
    cmd = argv[i + 1:]
    if set(opts) != {"socket", "model-id", "vocab", "tokenizer", "context"} or not cmd:
        raise SystemExit(__doc__)
    if not opts["socket"].startswith("/") or not opts["context"].isdigit():
        raise SystemExit(__doc__)
    return opts, cmd


def read_vocab(path):
    """The token strings and types of a GGUF file (tokenizer.ggml.tokens, tokenizer.ggml.token_type)."""
    with open(path, "rb") as f:
        def unpack(fmt):
            return struct.unpack(fmt, f.read(struct.calcsize(fmt)))[0]

        def string():
            return f.read(unpack("<Q"))

        def skip(kind):
            if kind == 8:
                f.seek(unpack("<Q"), 1)
            elif kind == 9:
                item, n = unpack("<I"), unpack("<Q")
                if item in GGUF_TYPES:
                    f.seek(n * struct.calcsize(GGUF_TYPES[item]), 1)
                else:
                    for _ in range(n):
                        skip(item)
            else:
                f.seek(struct.calcsize(GGUF_TYPES[kind]), 1)

        if f.read(4) != b"GGUF" or unpack("<I") < 2:
            raise ValueError("not a GGUF v2+ file")
        unpack("<Q")
        tokens = types = None
        for _ in range(unpack("<Q")):
            key, kind = string(), unpack("<I")
            if key == b"tokenizer.ggml.tokens" and kind == 9:
                item, n = unpack("<I"), unpack("<Q")
                if item != 8:
                    raise ValueError("token list is not strings")
                tokens = [string().decode("utf-8") for _ in range(n)]
            elif key == b"tokenizer.ggml.token_type" and kind == 9:
                item, n = unpack("<I"), unpack("<Q")
                if item != 5:
                    raise ValueError("token types are not int32")
                types = list(struct.unpack(f"<{n}i", f.read(4 * n)))
            else:
                skip(kind)
            if tokens is not None and types is not None:
                break
    if tokens is None or types is None or len(tokens) != len(types):
        raise ValueError("vocabulary not found")
    return tokens, types


def byte_decoder():
    """GPT-2 byte-level BPE: the printable character that stands for each byte, inverted."""
    bs = list(range(ord("!"), ord("~") + 1)) + list(range(ord("\xa1"), ord("\xac") + 1)) + list(range(ord("\xae"), ord("\xff") + 1))
    cs = bs[:]
    n = 0
    for b in range(256):
        if b not in bs:
            bs.append(b)
            cs.append(256 + n)
            n += 1
    return {chr(c): b for b, c in zip(bs, cs)}


class Vocab:
    def __init__(self, path):
        tokens, types = read_vocab(path)
        table = byte_decoder()
        # The bytes of each token as llama-server returns them (special tokens off): a normal token's bytes;
        # control and unused tokens give nothing.
        self.pieces = [bytes(table.get(ch, 0x3F) for ch in tok) if kind == TOKEN_NORMAL else b"" for tok, kind in zip(tokens, types)]

    def __len__(self):
        return len(self.pieces)

    def decode(self, ids):
        return b"".join(self.pieces[i] for i in ids).decode("utf-8", errors="replace")


class EngineError(Exception):
    def __init__(self, status, kind, message):
        super().__init__(message)
        self.status, self.kind, self.message = status, kind, message


class Engine:
    """The one Plasm process of this unit start and its one job."""

    def __init__(self, opts, cmd):
        self.model_id = opts["model-id"]
        self.vocab_path = opts["vocab"]
        self.tokenizer = opts["tokenizer"]
        self.limit = int(opts["context"]) - VERIFY_RESERVE
        self.lock = threading.Lock()
        self.state = "loading"      # loading -> ready -> used | failed
        self.vocab = None
        self.child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.exited = threading.Event()

    def load(self):
        """Wait for READY and the vocabulary; returns False when Plasm ended first."""
        vocab = {}
        reader = threading.Thread(target=lambda: vocab.setdefault("v", Vocab(self.vocab_path)), daemon=True)
        reader.start()
        for raw in self.child.stdout:
            if raw == b"READY\n":
                break
        else:
            return False
        reader.join()
        if "v" not in vocab:
            return False
        self.vocab = vocab["v"]
        with self.lock:
            if self.state == "loading":
                self.state = "ready"
        return True

    def healthy(self):
        return self.state == "ready" and self.child.poll() is None

    def tokenize(self, prompt):
        env = {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"), "LC_ALL": "C.UTF-8",
               # Tokenizing needs no GPU: hide it from the ROCm runtime.
               "ROCR_VISIBLE_DEVICES": "-1", "HIP_VISIBLE_DEVICES": "-1"}
        r = subprocess.run([self.tokenizer, "--model", self.vocab_path, "--stdin", "--ids", "--no-escape", "--log-disable"],
                           input=prompt.encode("utf-8"), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=120)
        if r.returncode != 0:
            raise EngineError(500, "server_error", "the tokenizer failed")
        ids = json.loads(r.stdout.decode("ascii").strip())
        if not isinstance(ids, list) or not all(isinstance(i, int) and 0 <= i < len(self.vocab) for i in ids):
            raise EngineError(500, "server_error", "the tokenizer returned invalid ids")
        return ids

    def complete(self, req):
        with self.lock:
            if self.state != "ready" or self.child.poll() is not None:
                raise EngineError(503, "unavailable_error", "the engine serves one job per start; restart it")
            self.state = "used"
        ids = self.tokenize(req["prompt"])
        n = len(ids)
        if n < 1 or n + 1 > self.limit:
            raise EngineError(400, "exceed_context_size_error",
                              f"the prompt is {n} tokens; this engine's context holds {self.limit} tokens for the prompt and the reply together ({self.limit + VERIFY_RESERVE} positions less {VERIFY_RESERVE} for speculative decoding)")
        max_new = min(req["max_tokens"], self.limit - n)
        self.child.stdin.write(struct.pack(f"<II{n}I", n, max_new, *ids))
        self.child.stdin.close()
        out = []
        for raw in self.child.stdout:
            if len(raw) == 19 and raw.startswith(b"T:") and raw.endswith(b"\n"):
                out.append(int(raw[2:18], 16))
        status = self.child.wait()
        if status != 0 or len(out) > max_new or any(i >= len(self.vocab) for i in out):
            raise EngineError(500, "server_error", f"the engine failed (exit status {status})")
        return {
            "id": "cmpl-plasm",
            "object": "text_completion",
            "created": int(time.time()),
            "model": self.model_id,
            "choices": [{"text": self.vocab.decode(out), "index": 0, "logprobs": None,
                         "finish_reason": "length" if len(out) >= max_new else "stop"}],
            "usage": {"prompt_tokens": n, "completion_tokens": len(out), "total_tokens": n + len(out),
                      "prompt_tokens_details": {"cached_tokens": 0}},
            "timings": {"cache_n": 0, "prompt_n": n, "predicted_n": len(out)},
        }


def check_request(engine, req):
    if not isinstance(req, dict) or set(req) - FIELDS:
        raise EngineError(400, "invalid_request_error", "the request has unknown fields")
    if req.get("model") != engine.model_id:
        raise EngineError(400, "invalid_request_error", "unknown model")
    prompt, max_tokens = req.get("prompt"), req.get("max_tokens")
    if not isinstance(prompt, str) or not prompt:
        raise EngineError(400, "invalid_request_error", "prompt must be a non-empty string")
    if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens < 1:
        raise EngineError(400, "invalid_request_error", "max_tokens must be a positive integer")
    if req.get("temperature", 0) != 0 or req.get("cache_prompt", False) is not False or req.get("stream", False) is not False:
        raise EngineError(400, "invalid_request_error", "only greedy, uncached, non-streamed requests are served")


def handler(engine):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def reply(self, status, body):
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        def error(self, e):
            self.reply(e.status, {"error": {"code": e.status, "type": e.kind, "message": e.message}})

        def do_GET(self):
            if self.path != "/health":
                return self.error(EngineError(404, "not_found_error", "not found"))
            if engine.healthy():
                return self.reply(200, {"status": "ok"})
            return self.error(EngineError(503, "unavailable_error", "loading model" if engine.state == "loading" else "not available"))

        def do_POST(self):
            try:
                if self.path != "/v1/completions":
                    raise EngineError(404, "not_found_error", "not found")
                length = int(self.headers.get("Content-Length", "-1"))
                if not 0 < length <= BODY_LIMIT:
                    raise EngineError(400, "invalid_request_error", "a JSON body of at most 1 MiB is required")
                try:
                    req = json.loads(self.rfile.read(length))
                except ValueError:
                    raise EngineError(400, "invalid_request_error", "the body is not JSON") from None
                check_request(engine, req)
                self.reply(200, engine.complete(req))
            except EngineError as e:
                self.error(e)
            except Exception:
                self.error(EngineError(500, "server_error", "the engine failed"))

    return Handler


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    opts, cmd = parse(sys.argv[1:])
    engine = Engine(opts, cmd)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(143))
    try:
        os.unlink(opts["socket"])
    except FileNotFoundError:
        pass
    server = Server(opts["socket"], handler(engine))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if not engine.load():
        # Plasm ended before its model was loaded: end the unit with its status (PID 1 stops the control group).
        status = engine.child.wait()
        return status if status else 1
    # Stay up after the job: /health answers 503 until the agent restarts the unit.
    engine.child.wait()
    threading.Event().wait()


if __name__ == "__main__":
    sys.exit(main())
