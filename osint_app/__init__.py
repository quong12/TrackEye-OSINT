"""TrackEye OSINT: a local open-source-intelligence workstation (server, eye stream, scans, web UI)."""
__version__ = "1.0.0"
APP_NAME = "TrackEye OSINT"


def build_id() -> str:
    """Fingerprint of the code on disk (names, sizes, modification times). A running server that reports
    another one was started before an update: the launcher replaces it instead of reusing it."""
    import hashlib
    import os
    root = os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha1()
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for f in sorted(files):
            if f.endswith((".py", ".js", ".css", ".html")):
                st = os.stat(os.path.join(folder, f))
                h.update(f"{os.path.relpath(os.path.join(folder, f), root)}|{st.st_size}|{st.st_mtime_ns};".encode())
    return h.hexdigest()[:16]
