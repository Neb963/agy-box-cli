"""Synthetic SOCKS5 exits and a real isolated TCP destination; no internet access."""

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
            if (host, port) != (TARGET, PORT):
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
