"""Synthetic SOCKS5 exits and a real isolated TCP destination; no internet access."""

import json
import ssl
import socket
import socketserver
import struct
import sys
import threading
from pathlib import Path

TARGET = "93.184.216.34"
PORT = 18080
EXITS = {"10.64.0.2": "198.51.100.11", "10.64.0.3": "198.51.100.12",
         "10.64.0.4": "198.51.100.13"}


def exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Destination(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(12)
        self.request.sendall((self.client_address[0] + "\n").encode())
        try:
            while True:
                data = self.request.recv(65536)
                if not data:
                    self.request.sendall(b"EOF")
                    self.request.shutdown(socket.SHUT_WR)
                    return
                self.request.sendall(data)
        except (OSError, EOFError):
            return


PUBLIC = {"198.51.100.11": "45.67.89.11", "198.51.100.12": "45.67.89.12",
          "198.51.100.13": "45.67.89.13"}
RELAYS = {"198.51.100.11": "se-got-wg-001", "198.51.100.12": "se-got-wg-002",
          "198.51.100.13": "se-got-wg-003"}
DNS = ("1.1.1.1", "1.0.0.1")


class TLSService(Server):
    def get_request(self):
        client, address = super().get_request()
        client.settimeout(8)
        try:
            return self.context.wrap_socket(client, server_side=True), address
        except (OSError, ssl.SSLError):
            client.close()
            raise


class Dot(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while True:
                query = exact(self.request, struct.unpack("!H", exact(self.request, 2))[0])
                if len(query) < 17 or query[4:6] != b"\x00\x01":
                    return
                end = 12
                labels = []
                while query[end]:
                    n = query[end]
                    if n > 63 or end + n >= len(query):
                        return
                    labels.append(query[end+1:end+1+n].decode("ascii"))
                    end += n + 1
                end += 1
                qtype, qclass = struct.unpack("!HH", query[end:end+4])
                question = query[12:end+4]
                name = ".".join(labels).lower()
                with open(self.server.directory / "dns-observed", "a", encoding="ascii") as log:
                    log.write(f"{self.client_address[0]} {name} {qtype}\n")
                answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 1, 4)
                          + socket.inet_aton(TARGET)) if (qtype, qclass) == (1, 1) else b""
                reply = query[:2] + struct.pack("!HHHHH", 0x8180, 1, bool(answer), 0, 0) + question + answer
                self.request.sendall(struct.pack("!H", len(reply)) + reply)
        except (OSError, EOFError, IndexError, UnicodeError, struct.error):
            return


class ConnectionCheck(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                request += exact(self.request, 1)
            if not request.startswith(b"GET /json HTTP/"):
                return
            source = self.client_address[0]
            entry = {"ip": PUBLIC[source], "mullvad_exit_ip": True,
                     "mullvad_exit_ip_hostname": RELAYS[source]}
            override = self.server.directory / ("override-" + source)
            if override.exists():
                entry.update(json.loads(override.read_text()))
            with open(self.server.directory / "https-observed", "a", encoding="ascii") as log:
                log.write(f"{source} {entry['ip']} {entry['mullvad_exit_ip_hostname']}\n")
            body = json.dumps(entry).encode()
            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
                                 + str(len(body)).encode() + b"\r\n\r\n" + body)
        except (OSError, EOFError, KeyError):
            return


def pump(source, destination):
    try:
        while True:
            chunk = source.recv(65536)
            if not chunk:
                break
            destination.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(12)
        try:
            version, count = exact(client, 2)
            if version != 5 or 0 not in exact(client, count):
                return
            client.sendall(b"\x05\x00")
            version, command, reserved, address_type = exact(client, 4)
            if (version, command, reserved, address_type) != (5, 1, 0, 1):
                return
            host = socket.inet_ntoa(exact(client, 4))
            port = struct.unpack("!H", exact(client, 2))[0]
            endpoint = self.server.server_address[0]
            # An independent record of every attempted original destination.
            with open(self.server.log, "a", encoding="ascii") as stream:
                stream.write(f"{endpoint} {host} {port}\n")
            if (host, port) not in ((TARGET, PORT), (TARGET, 443), *((x, 853) for x in DNS)):
                client.sendall(b"\x05\x02\x00\x01" + b"\x00" * 6)
                return
            with socket.create_connection((host, port), timeout=12,
                                          source_address=(EXITS[endpoint], 0)) as remote:
                remote.settimeout(12)
                client.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
                forward = threading.Thread(target=pump, args=(client, remote), daemon=True)
                forward.start()
                pump(remote, client)
                forward.join(timeout=13)
        except (OSError, EOFError):
            return


def main():
    directory = Path(sys.argv[1])
    servers = [Server((TARGET, PORT), Destination)]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "server.crt", directory / "server.key")
    for address, port, handler in ((TARGET, 443, ConnectionCheck), *((x, 853, Dot) for x in DNS)):
        service = TLSService((address, port), handler)
        service.context = context
        service.directory = directory
        servers.append(service)
    for endpoint in EXITS:
        server = Server((endpoint, 1080), Socks)
        server.log = directory / "observed"
        servers.append(server)
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    (directory / "ready").touch()
    threading.Event().wait()


if __name__ == "__main__":
    main()
