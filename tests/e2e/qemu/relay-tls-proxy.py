"""TLS termination for the disposable Fedora relay test."""

import http.client
import http.server
import ssl


class RelayProxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def forward(self):
        length = int(self.headers.get("Content-Length", "0"))
        health_check = self.command == "GET" and self.path == "/healthz"
        if not 0 <= length <= 8192 or not (
            health_check or self.path.startswith("/relay/v1/")
        ):
            self.send_error(400)
            return
        headers = {
            name: self.headers[name]
            for name in ("Content-Type", "X-Relay-Token")
            if name in self.headers
        }
        upstream = http.client.HTTPConnection("127.0.0.1", 3478, timeout=5)
        try:
            upstream.request(self.command, self.path, self.rfile.read(length), headers)
            response = upstream.getresponse()
            payload = response.read()
            self.send_response(response.status)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Type", response.getheader("Content-Type", "application/json"))
            self.end_headers()
            self.wfile.write(payload)
        finally:
            upstream.close()

    do_GET = forward
    do_POST = forward

    def log_message(self, *_args):
        pass


server = http.server.ThreadingHTTPServer(("10.42.0.10", 443), RelayProxy)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/etc/zorva/tls-cert.pem", "/etc/zorva/tls-key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
