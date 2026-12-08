"""A stand-in llama-server for tests/test_engine_contract.py: the two contract
routes on the UNIX socket in $SOCKET, deterministic log-probabilities per
prompt. Not a test module. MOCK_MODE=leak keeps state between requests the way
a broken job boundary would: a request that shares a prefix with an earlier one
reports reused tokens and runs faster, and its log-probabilities shift."""
import hashlib
import http.server
import json
import os
import socketserver

MODE = os.environ.get("MOCK_MODE", "ok")
STATE = {"seen": []}


def logprobs(prompt, n, shift):
    seed = hashlib.sha256(prompt.encode()).digest()
    content = []
    for i in range(n):
        top = [{"token": f"t{(seed[i % 32] + j) % 50}", "logprob": -0.1 * (j + 1) - seed[(i + j) % 32] / 2550 + shift}
               for j in range(10)]
        content.append({"token": top[0]["token"], "logprob": top[0]["logprob"], "top_logprobs": top})
    return content


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200 if self.path == "/health" else 404, {"status": "ok"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path != "/v1/completions" or body.get("cache_prompt") is not False:
            return self.reply(400, {"error": "not the fixed request"})
        prompt = body["prompt"]
        words = len(prompt.split())
        if words > 4096:
            return self.reply(400, {"error": {"type": "exceed_context_size_error"}})
        shared = 0
        if MODE == "leak":
            for earlier in STATE["seen"]:
                common = 0
                while common < min(len(earlier), len(prompt)) and earlier[common] == prompt[common]:
                    common += 1
                shared = max(shared, common // 4)
        STATE["seen"].append(prompt)
        n = min(body["max_tokens"], 32)
        shift = 0.3 if MODE == "leak" and shared else 0.0
        answer = {
            "model": body["model"],
            "choices": [{"text": "x", "logprobs": {"content": logprobs(prompt, n, shift)} if body.get("n_probs") else None}],
            "usage": {"prompt_tokens": words, "completion_tokens": n, "prompt_tokens_details": {"cached_tokens": 0}},
            "timings": {"cache_n": shared, "prompt_n": words - shared, "prompt_ms": 100.0 * (words - shared) / max(words, 1) + 1},
        }
        self.reply(200, answer)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


if __name__ == "__main__":
    with Server(os.environ["SOCKET"], Handler) as server:
        server.serve_forever()
