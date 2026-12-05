"""TrackEye's ASCII eye, rendered in a background thread and served as an MJPEG stream.
The page sends where the mouse is relative to the eye's picture, so this works the same on
Windows and Linux (no Win32 cursor calls)."""
from __future__ import annotations

import io
import os
import sys
import threading
import time

os.environ.setdefault("PYGAME_HIDE_SUPPORT_PROMPT", "1")

import numpy as np

EYE_GAMMA, EYE_GAIN = 0.75, 2.4      # brightens the eye once shrunk (its glyphs average out darker)
EYE_FADE = (0.62, 1.0)               # the eye's edges melt into the black between these radii
STREAM_W = 720                       # width of the streamed picture
FPS = 30


class EyeStream:
    def __init__(self) -> None:
        self.cond = threading.Condition()
        self.jpeg: bytes = b""
        self.frame_id = 0
        self.clients = 0
        self.error = ""
        self.ready = False
        self.gaze = (0.0, 0.0)               # cursor, in pixels of the displayed eye picture
        self.view = (0.0, 0.0)               # displayed size of the eye picture (0 = unknown)
        self.blink = False
        self.held = False
        self.stop = threading.Event()
        threading.Thread(target=self._run, name="eye", daemon=True).start()

    # -- inputs from the page --------------------------------------------------------------
    def set_gaze(self, x: float, y: float, w: float, h: float, held: bool = False) -> None:
        self.gaze, self.view, self.held = (x, y), (w, h), held

    def request_blink(self) -> None:
        self.blink = True

    # -- the stream ---------------------------------------------------------------------------
    def wait_frame(self, last_id: int, timeout: float = 2.0):
        with self.cond:
            if self.frame_id == last_id:
                self.cond.wait(timeout)
            return self.frame_id, self.jpeg

    def _run(self) -> None:
        try:
            import pygame
            from PIL import Image
            sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            import trackEye
            pygame.font.init()
            eye = trackEye.TrackEye()
        except Exception as error:                         # no pygame / trackEye: the app runs without the eye
            self.error = f"{type(error).__name__}: {error}"
            print(f"[EYE] disabled: {self.error}")
            return
        W, H = trackEye.WIDTH, trackEye.HEIGHT
        out_w, out_h = STREAM_W, round(STREAM_W * H / W)
        surface = pygame.Surface((W, H))
        lut = np.clip(255 * (np.arange(256) / 255.0) ** EYE_GAMMA * EYE_GAIN, 0, 255).astype(np.uint8)
        yy, xx = np.meshgrid((np.arange(out_h) - (out_h - 1) / 2) / (out_h / 2),
                             (np.arange(out_w) - (out_w - 1) / 2) / (out_w / 2), indexing="ij")
        f = np.clip((np.hypot(xx, yy) - EYE_FADE[0]) / (EYE_FADE[1] - EYE_FADE[0]), 0.0, 1.0)
        fade = (1.0 - f * f * (3 - 2 * f)).astype(np.float32)
        self.ready = True
        t0 = last = time.perf_counter()
        idle_since = None
        while not self.stop.is_set():
            if self.clients == 0:
                time.sleep(0.1)
                last = time.perf_counter()
                continue
            now = time.perf_counter()
            t, dt, last = now - t0, min(now - last, 0.1), now
            if self.blink:
                eye.start_blink(t)
                self.blink = False
            eye.held = self.held
            vw, vh = self.view
            if vw <= 0:                                   # nothing known yet: look straight ahead
                vw, vh = out_w, out_h
                gaze = (vw * trackEye.GLOBE_CX / W, vh * trackEye.GLOBE_CY / H)
            else:
                gaze = self.gaze
            yaw, pitch, pupil, lid_open, threat = eye.update(t, dt, gaze, (0.0, 0.0, vw / W, vh / H))
            if eye.overdrive and threat <= 0.0:          # calm again: the glitches stop
                idle_since = idle_since or t
                if t - idle_since > 4.0:
                    eye.overdrive, idle_since = False, None
            glitch = eye.glitch_level(t)
            eye.render_frame(t, yaw, pitch, pupil, lid_open, threat, glitch)
            eye.draw(surface, glitch)
            small = np.asarray(Image.fromarray(eye.image).resize((out_w, out_h), Image.BILINEAR))
            grey = (lut[small] * fade).astype(np.uint8)
            buf = io.BytesIO()
            Image.fromarray(grey).save(buf, "JPEG", quality=84)
            with self.cond:
                self.jpeg = buf.getvalue()
                self.frame_id += 1
                self.cond.notify_all()
            spare = 1.0 / FPS - (time.perf_counter() - now)
            if spare > 0:
                time.sleep(spare)
