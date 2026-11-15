
#!/usr/bin/env python3

import argparse

import json

import re

import subprocess

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pathlib import Path

from urllib.parse import urlparse, parse_qs



BASE_DIR = Path("/opt/outlook-graph-mail")

TOKEN_FILE = BASE_DIR / "bridge_token"

OUTLOOK_CMD = "/usr/local/bin/outlook-mail"





def load_token():

    return TOKEN_FILE.read_text(encoding="utf-8").strip()





def run_outlook(args):

    result = subprocess.run(

        [OUTLOOK_CMD] + args,

        cwd=str(BASE_DIR),

        text=True,

        capture_output=True,

        timeout=120,

    )

    return {

        "ok": result.returncode == 0,

        "returncode": result.returncode,

        "stdout": result.stdout,

        "stderr": result.stderr,

    }





def get_one(qs, key, default=""):

    return qs.get(key, [default])[0]





def valid_domain(domain):

    return re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain or "") is not None





def safe_limit(value, default=10, maximum=500):

    try:

        n = int(value)

    except Exception:

        n = default

    return max(1, min(n, maximum))





class Handler(BaseHTTPRequestHandler):

    def send_json(self, status, data):

        body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")

        self.send_response(status)

        self.send_header("Content-Type", "application/json; charset=utf-8")

        self.send_header("Content-Length", str(len(body)))

        self.end_headers()

        self.wfile.write(body)



    def authorized(self):

        if self.path.startswith("/health"):

            return True

        supplied = self.headers.get("X-Bridge-Token", "")

        return supplied == load_token()



    def do_GET(self):

        if not self.authorized():

            self.send_json(403, {"ok": False, "error": "forbidden"})

            return



        parsed = urlparse(self.path)

        qs = parse_qs(parsed.query)

        path = parsed.path



        try:

            if path == "/health":

                self.send_json(200, {"ok": True, "service": "outlook-bridge"})

                return



            if path == "/auth-test":

                self.send_json(200, run_outlook(["auth-test"]))

                return



            if path == "/read-junk":

                limit = safe_limit(get_one(qs, "limit", "10"), default=10)

                self.send_json(200, run_outlook(["read-junk", "--limit", str(limit), "--json"]))

                return



            if path == "/add-domain":

                domain = get_one(qs, "domain", "").strip().lower()

                if not valid_domain(domain):

                    self.send_json(400, {"ok": False, "error": "invalid domain"})

                    return

                self.send_json(200, run_outlook(["add-domain", domain]))

                return



            if path == "/list-domains":

                self.send_json(200, run_outlook(["list-domains"]))

                return



            if path == "/clean-junk":

                limit = safe_limit(get_one(qs, "limit", "100"), default=100)

                apply = get_one(qs, "apply", "false").lower() in ("1", "true", "yes", "ja")

                args = ["clean-junk", "--limit", str(limit)]

                if apply:

                    args.append("--apply")

                self.send_json(200, run_outlook(args))

                return



            self.send_json(404, {"ok": False, "error": "not found"})



        except Exception as e:

            self.send_json(500, {"ok": False, "error": str(e)})



    def log_message(self, fmt, *args):

        return





def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--host", default="0.0.0.0")

    parser.add_argument("--port", type=int, default=8765)

    args = parser.parse_args()



    server = ThreadingHTTPServer((args.host, args.port), Handler)

    print(f"Outlook bridge listening on {args.host}:{args.port}", flush=True)

    server.serve_forever()





if __name__ == "__main__":

    main()

