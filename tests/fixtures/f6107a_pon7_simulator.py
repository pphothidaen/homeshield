"""Local offline HTTP simulator for ZTE F6107A PON_7.0 firmware."""

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_SNAPSHOT_PATH = Path(__file__).resolve().parent / "f6107a_pon7_snapshot.json"

WebFacEntryHandler = Callable[[bytes, Dict[str, Any]], Optional[Tuple[int, bytes]]]


def load_pon7_snapshot(path: Path = DEFAULT_SNAPSHOT_PATH) -> Dict[str, Any]:
    """Load the sanitized F6107A PON_7.0 snapshot fixture from JSON."""
    return json.loads(path.read_text(encoding="utf-8"))


class _Pon7ThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


VALID_SIMULATOR_MODES = {
    "pon7_default",
    "malformed_re_rand",
    "auth_rejected",
    "v2_compat",
}


class F6107APon7Simulator:
    """Offline HTTP simulator reproducing observed 192.168.1.1 F6107A_PON_7.0 behavior."""

    def __init__(
        self,
        snapshot: Optional[Dict[str, Any]] = None,
        web_fac_entry_handler: Optional[WebFacEntryHandler] = None,
        mode: str = "pon7_default",
    ) -> None:
        if mode not in VALID_SIMULATOR_MODES:
            raise ValueError(f"Unsupported simulator mode {mode!r}; expected one of {sorted(VALID_SIMULATOR_MODES)}")
        self.snapshot: Dict[str, Any] = snapshot if snapshot is not None else load_pon7_snapshot()
        self.web_fac_entry_handler = web_fac_entry_handler
        self.mode: str = mode
        self.mac_bytes: bytes = bytes.fromhex(self.snapshot["device"]["mac"].replace(":", ""))
        self.requests_log: List[Tuple[str, str, bytes]] = []
        self.state: Dict[str, Any] = {}
        self._lock = threading.Lock()
        self._server: Optional[_Pon7ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.host: str = "127.0.0.1"
        self.port: int = 0

    def get_state(self) -> Dict[str, Any]:
        """Return a shallow thread-safe snapshot of simulator state."""
        with self._lock:
            return dict(self.state)

    def get_requests_log(self) -> List[Tuple[str, str, bytes]]:
        """Return a thread-safe snapshot of recorded requests."""
        with self._lock:
            return list(self.requests_log)

    def start(self) -> "F6107APon7Simulator":
        """Start the local HTTP simulator on an ephemeral loopback port."""
        if self._server is not None:
            return self
        simulator = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _record(self, method: str, path: str, body: bytes) -> None:
                with simulator._lock:
                    simulator.requests_log.append((method, path, body))

            def _drop_connection(self) -> None:
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    self.connection.close()
                except OSError:
                    pass

            def _send_response_bytes(
                self,
                status: int,
                body: bytes,
                headers: Optional[Dict[str, str]] = None,
            ) -> None:
                self.send_response(status)
                if headers:
                    for key, val in headers.items():
                        self.send_header(key, val)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)
                self.close_connection = True

            def do_GET(self) -> None:
                self._record("GET", self.path, b"")
                if self.path == "/":
                    root_cfg = simulator.snapshot["http_root"]
                    title = root_cfg["title"]
                    html = (
                        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\" "
                        "\"http://www.w3.org/TR/html4/transitional.dtd\">\n"
                        "<html xmlns=\"http://www.w3.org/1999/xhtml\">\n"
                        f"<head><title>{title}</title></head>\n"
                        "<body>F6107A Web UI</body>\n</html>\n"
                    ).encode("utf-8")
                    self._send_response_bytes(
                        root_cfg["status"],
                        html,
                        headers=root_cfg["headers"],
                    )
                    return
                self._send_response_bytes(404, b"Not Found\n")

            def do_POST(self) -> None:
                try:
                    length = max(0, int(self.headers.get("Content-Length", "0") or "0"))
                except ValueError:
                    length = 0
                body = self.rfile.read(length) if length > 0 else b""
                self._record("POST", self.path, body)

                if self.path == "/webFac":
                    web_fac = simulator.snapshot["web_fac"]
                    init_cfg = web_fac["send_sq_init"]
                    req_cfg = web_fac["request_factory_mode"]
                    rand_cfg = web_fac["send_sq_rand"]

                    if body == init_cfg["body"].encode("ascii"):
                        self._send_response_bytes(
                            init_cfg["status"],
                            init_cfg["response_body"].encode("utf-8"),
                        )
                        return

                    if body == req_cfg["body"].encode("ascii") and req_cfg.get("drop_connection", True):
                        self._drop_connection()
                        return

                    if body.startswith(rand_cfg["prefix"].encode("ascii")):
                        client_rand_raw = body[len(rand_cfg["prefix"]):].strip().decode("ascii", errors="replace")
                        with simulator._lock:
                            simulator.state["last_client_rand"] = client_rand_raw
                        if simulator.mode == "malformed_re_rand":
                            self._send_response_bytes(200, b"re_rand=bad")
                            return
                        if simulator.mode == "v2_compat":
                            self._send_response_bytes(200, b"newrand=15")
                            return
                        server_rand = rand_cfg["server_rand"]
                        seed_trunc = rand_cfg["rand_seed_trunc"]
                        payload = (
                            f"re_rand={server_rand}&{seed_trunc}&".encode("ascii")
                            + simulator.mac_bytes
                        )
                        self._send_response_bytes(rand_cfg["status"], payload)
                        return

                    self._send_response_bytes(400, b"Bad Request\n")
                    return

                if self.path == "/webFacEntry":
                    if simulator.web_fac_entry_handler is not None:
                        state_snapshot = simulator.get_state()
                        result = simulator.web_fac_entry_handler(body, state_snapshot)
                        if result is not None:
                            status, resp_bytes = result
                            self._send_response_bytes(status, resp_bytes)
                            return
                    if simulator.mode in ("auth_rejected", "v2_compat"):
                        self._send_response_bytes(401, b"Unauthorized")
                        return
                    self._drop_connection()
                    return

                self._send_response_bytes(404, b"Not Found\n")

        self._server = _Pon7ThreadingHTTPServer((self.host, 0), _Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        """Stop the local HTTP simulator and close its socket."""
        srv = self._server
        thr = self._thread
        self._server = None
        self._thread = None
        try:
            if srv is not None:
                srv.shutdown()
        finally:
            if srv is not None:
                srv.server_close()
            if thr is not None:
                thr.join(timeout=2)

    def __enter__(self) -> "F6107APon7Simulator":
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
