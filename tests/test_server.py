import http.server
import urllib.parse

PORT = 8899


class FakeWaf(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, server="nginx"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", server)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        q = qs.get("q", [""])[0]
        low = q.lower()

        if parsed.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.example.com/search?q=" + urllib.parse.quote(q))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if "<script" in low or "onerror" in low or "union select" in low:
            self._send(403, "<html><body>Attention Required! | Cloudflare</body></html>", server="cloudflare")
            return

        if "alert(" in low:
            self._send(429, "<html><body>rate limit exceeded</body></html>")
            return

        self._send(200, f"<html><body>Search results for {q}</body></html>")


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", PORT), FakeWaf).serve_forever()
