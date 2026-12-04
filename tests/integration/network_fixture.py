"""Synthetic SOCKS5 exits and a real isolated TCP destination; no internet access."""

import base64
import hashlib
import hmac
import json
import os
import re
import ssl
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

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
            secured = self.context.wrap_socket(client, server_side=True)
            # DoT query delay must not be confused with the synthetic
            # server's idle socket deadline (handshake is still bounded).
            if self.server_address[1] == 853:
                secured.settimeout(45)
            return secured, address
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
                delay = self.server.directory / "p17-dns-delay"
                delayed = self.client_address[0] == EXITS["10.64.0.2"] and delay.is_file()
                if delayed:
                    with open(self.server.directory / "delay-observed", "a", encoding="ascii") as trace:
                        trace.write(f"{time.monotonic():.3f} receive {name} {qtype}\n")
                    time.sleep(float(delay.read_text()))
                with open(self.server.directory / "dns-observed", "a", encoding="ascii") as log:
                    log.write(f"{self.client_address[0]} {name} {qtype}\n")
                answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 1, 4)
                          + socket.inet_aton(TARGET)) if (qtype, qclass) == (1, 1) else b""
                reply = query[:2] + struct.pack("!HHHHH", 0x8180, 1, bool(answer), 0, 0) + question + answer
                self.request.sendall(struct.pack("!H", len(reply)) + reply)
                if delayed:
                    with open(self.server.directory / "delay-observed", "a", encoding="ascii") as trace:
                        trace.write(f"{time.monotonic():.3f} sent {name} {qtype}\n")
        except (OSError, EOFError, IndexError, UnicodeError, struct.error):
            return



def git_http(connection, directory, request, source):
    """Disposable, authenticated native Git smart-HTTP backend, not GitHub."""
    header, _, initial = request.partition(b"\r\n\r\n")
    lines = header.split(b"\r\n")
    method, raw_target, protocol = lines[0].decode("ascii").split(" ")
    target = urlsplit(raw_target)
    allowed = ("/p10-ci.git/info/refs", "/p10-ci.git/git-upload-pack", "/p10-ci.git/git-receive-pack")
    if target.path not in allowed or method not in ("GET", "POST"):
        return
    headers = dict((k.lower(), v.strip()) for k,v in
                   (line.split(b":",1) for line in lines[1:] if b":" in line))
    authorization = headers.get(b"authorization", b"")
    authenticated = False
    if authorization.startswith(b"Basic "):
        try:
            user, sep, password = base64.b64decode(authorization[6:],validate=True).partition(b":")
            authenticated = bool(user and sep and any(hmac.compare_digest(password,
                hashlib.sha256(("P10-disposable-access:"+str(n)).encode()).hexdigest().encode())
                for n in (1,2)))
        except ValueError:
            pass
    if not authenticated:
        connection.sendall(b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="Disposable Git"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        return
    size = int(headers.get(b"content-length",b"0"))
    if not 0 <= size <= 1024*1024 or len(initial)>size or b"transfer-encoding" in headers:
        return
    if headers.get(b"expect",b"").lower()==b"100-continue":
        connection.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
    body = initial + exact(connection,size-len(initial))
    env = {"PATH":"/usr/bin:/usr/sbin","LANG":"C.UTF-8","HOME":"/",
           "GIT_PROJECT_ROOT":str(directory),"GIT_HTTP_EXPORT_ALL":"1",
           "PATH_INFO":target.path,"QUERY_STRING":target.query,
           "REQUEST_METHOD":method,"CONTENT_LENGTH":str(size),
           "CONTENT_TYPE":headers.get(b"content-type",b"").decode("ascii"),
           "REMOTE_USER":"synthetic-ci","SERVER_PROTOCOL":"HTTP/1.1",
           "HTTP_GIT_PROTOCOL":headers.get(b"git-protocol",b"").decode("ascii")}
    result = subprocess.run(["/usr/bin/git","http-backend"],env=env,cwd="/",input=body,
                            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
    if result.returncode or len(result.stdout)>2*1024*1024:
        return
    raw_header, separator, response = result.stdout.partition(b"\r\n\r\n")
    if not separator:
        return
    status=b"200 OK"
    native=[]
    for line in raw_header.split(b"\r\n"):
        if line.lower().startswith(b"status:"):
            status=line.split(b":",1)[1].strip()
        elif not line.lower().startswith((b"content-length:",b"connection:")):
            native.append(line)
    connection.sendall(b"HTTP/1.1 "+status+b"\r\n"+b"\r\n".join(native)+
                       b"\r\nConnection: close\r\nContent-Length: "+str(len(response)).encode()+
                       b"\r\n\r\n"+response)
    if status.startswith(b"200 "):
        with open(directory/"git-observed","a",encoding="ascii") as log:
            log.write(source+" "+method+" "+target.path.rsplit("/",1)[1]+"\n")


def registry_http(connection, directory, request, source):
    """A fixed read-only OCI distribution fixture with actual digest blobs."""
    method, path, _ = request.split(b"\r\n", 1)[0].decode("ascii").split(" ")
    registry = directory / "p13-registry"
    media = "application/json"
    kind, digest = "ping", None
    if method not in ("GET", "HEAD") or not registry.is_dir():
        return
    if path == "/v2/":
        body = b"{}"
    else:
        match = re.fullmatch(r"/v2/p13/fixture/(manifests|blobs)/(sha256:[0-9a-f]{64})", path)
        if not match:
            return
        digest = match[2]
        kind = "manifest" if match[1] == "manifests" else "blob"
        if kind == "manifest":
            if digest != (registry / "manifest-digest").read_text():
                return
            media = "application/vnd.oci.image.manifest.v1+json"
        else:
            media = "application/octet-stream"
        blob = registry / digest
        if not blob.is_file():
            return
        body = blob.read_bytes()
        if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
            return
    header = ("HTTP/1.1 200 OK\r\nDocker-Distribution-Api-Version: registry/2.0\r\n"
              f"Content-Type: {media}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n")
    if digest:
        header += "Docker-Content-Digest: " + digest + "\r\n"
    connection.sendall((header + "\r\n").encode() + (body if method == "GET" else b""))
    with open(directory / "registry-observed", "a", encoding="ascii") as log:
        log.write(f"{source} {method} {kind}\n")


class ConnectionCheck(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                request += exact(self.request, 1)
            source = self.client_address[0]
            if request.startswith((b"GET /v2/", b"HEAD /v2/")):
                registry_http(self.request, self.server.directory, request, source)
                return
            if not request.startswith(b"GET /json HTTP/"):
                if request.startswith((b"GET /p10-ci.git/",b"POST /p10-ci.git/")):
                    git_http(self.request,self.server.directory,request,source)
                return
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
        except (OSError, EOFError, KeyError, ValueError, UnicodeError, subprocess.TimeoutExpired):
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
                # The fixture must not truncate a production-bounded DoT
                # transaction with its shorter generic transport timeout.
                remote.settimeout(45 if port == 853 else 12)
                if port == 853:
                    client.settimeout(45)
                client.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
                forward = threading.Thread(target=pump, args=(client, remote), daemon=True)
                forward.start()
                pump(remote, client)
                forward.join(timeout=46 if port == 853 else 13)
        except (OSError, EOFError):
            return


def main():
    directory = Path(sys.argv[1])
    subprocess.run(["/usr/bin/git","init","--bare","--initial-branch=main",str(directory/"p10-ci.git")],
                   check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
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
