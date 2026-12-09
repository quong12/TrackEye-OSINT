"""Photo: EXIF metadata (camera, date, software, GPS -> map + address), hashes, error level analysis."""
from __future__ import annotations

import collections
import hashlib
import io
import itertools
import threading
from fractions import Fraction

from .. import net
from ..jobs import Job

MEDIA: "collections.OrderedDict[str, tuple]" = collections.OrderedDict()   # id -> (bytes, mime)
MEDIA_MAX = 40                                 # files kept in memory; the oldest go first
MAX_PIXELS = 80_000_000
FORMATS = {"JPEG": "image/jpeg", "PNG": "image/png", "WEBP": "image/webp", "TIFF": "image/tiff", "GIF": "image/gif",
           "BMP": "image/bmp", "MPO": "image/jpeg"}
_media_ids = itertools.count(1)
_media_lock = threading.Lock()


class BadImage(ValueError):
    pass


def check_image(data: bytes) -> str:
    """The real format of an upload (not the type the browser claims). Refuses anything else."""
    from PIL import Image
    if not data:
        raise BadImage("empty file")
    try:
        with Image.open(io.BytesIO(data)) as img:
            fmt = img.format
            if img.width * img.height > MAX_PIXELS:
                raise BadImage("image too large (pixels)")
            img.verify()
    except BadImage:
        raise
    except Exception:
        raise BadImage("not an image this tool can read (jpg, png, webp, tiff, gif, bmp)")
    if fmt not in FORMATS:
        raise BadImage(f"unsupported format {fmt}")
    return FORMATS[fmt]


def store(data: bytes, mime: str) -> str:
    """mime must come from check_image (or be a PNG we generated)."""
    with _media_lock:
        key = f"m{next(_media_ids)}"
        MEDIA[key] = (data, mime)
        while len(MEDIA) > MEDIA_MAX:
            MEDIA.popitem(last=False)
        return key


def _num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError, ZeroDivisionError):
        if isinstance(v, tuple) and len(v) == 2 and v[1]:
            return v[0] / v[1]
        return 0.0


def _dms(values, ref) -> float:
    d, m, s = (_num(x) for x in values)
    deg = d + m / 60 + s / 3600
    return -deg if str(ref).upper() in ("S", "W") else deg


def _fmt(v) -> str:
    if isinstance(v, bytes):
        try:
            v = v.decode("utf-8", "ignore").strip("\x00 ")
        except Exception:
            v = v.hex()
        return v[:120]
    if isinstance(v, (Fraction,)) or type(v).__name__ == "IFDRational":
        f = _num(v)
        return f"{f:g}"
    if isinstance(v, tuple):
        return ", ".join(_fmt(x) for x in v)[:120]
    return str(v)[:200]


def run(job: Job, media_id: str, filename: str, opts: dict) -> None:
    from PIL import ExifTags, Image, ImageChops, ImageEnhance

    data, mime = MEDIA[media_id]
    job.log(f"[*] file  {filename}  ({len(data) / 1024:.0f} KB)", "head")
    img = Image.open(io.BytesIO(data))
    job.table("File", [
        ["Name", filename], ["Format", img.format], ["Mode", img.mode],
        ["Size", f"{img.width} x {img.height} px  ({img.width * img.height / 1e6:.1f} MP)"],
        ["Bytes", f"{len(data):,}"],
        ["MD5", hashlib.md5(data).hexdigest()], ["SHA-256", hashlib.sha256(data).hexdigest()],
    ])
    job.hit("file", filename, hashlib.sha256(data).hexdigest(), meta={"size": len(data), "sha256": hashlib.sha256(data).hexdigest()})

    # -- EXIF --------------------------------------------------------------------------------
    exif = img.getexif()
    tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
    try:
        tags.update({ExifTags.TAGS.get(k, str(k)): v for k, v in exif.get_ifd(ExifTags.IFD.Exif).items()})
    except Exception:
        pass
    gps = {}
    try:
        gps = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in exif.get_ifd(ExifTags.IFD.GPSInfo).items()}
    except Exception:
        pass
    skip = {"MakerNote", "UserComment", "PrintImageMatching", "ComponentsConfiguration", "SceneType",
            "ExifOffset", "GPSInfo", "JPEGInterchangeFormat", "JPEGInterchangeFormatLength"}
    if not tags and not gps:
        job.log("[-] no EXIF metadata (stripped: social networks remove it on upload)", "warn")
    else:
        job.log(f"[+] {len(tags)} EXIF tags", "ok")
        camera = " ".join(str(tags.get(k, "")).strip("\x00 ") for k in ("Make", "Model")).strip()
        job.table("Capture", [
            ["Camera", camera], ["Lens", tags.get("LensModel")],
            ["Date in the file (camera clock, no time zone)", tags.get("DateTimeOriginal") or tags.get("DateTime")],
            ["Software", tags.get("Software")], ["Artist", tags.get("Artist")],
            ["Copyright", tags.get("Copyright")], ["Owner", tags.get("CameraOwnerName")],
            ["Serial", tags.get("BodySerialNumber")],
            ["Exposure", f"1/{round(1 / _num(tags['ExposureTime']))} s" if _num(tags.get("ExposureTime")) else None],
            ["Aperture", f"f/{_num(tags['FNumber']):g}" if tags.get("FNumber") else None],
            ["ISO", tags.get("ISOSpeedRatings")],
            ["Focal", f"{_num(tags['FocalLength']):g} mm" if tags.get("FocalLength") else None],
        ])
        if camera:
            job.hit("device", camera, camera, meta={"serial": tags.get("BodySerialNumber")})
        for who in ("Artist", "CameraOwnerName", "Copyright"):
            if tags.get(who):
                job.hit("person", _fmt(tags[who]), meta={"from": f"EXIF {who}"})
        job.table("All EXIF tags", [[k, _fmt(v)] for k, v in sorted(tags.items()) if k not in skip])
    for key, value in (img.info or {}).items():                    # PNG text chunks, comments
        if isinstance(value, (str, bytes)) and key not in ("icc_profile", "exif", "xmp"):
            job.table("Embedded text", [[key, _fmt(value)]], key="embedded")

    # -- GPS -----------------------------------------------------------------------------------
    if "GPSLatitude" in gps and "GPSLongitude" in gps:
        lat = _dms(gps["GPSLatitude"], gps.get("GPSLatitudeRef", "N"))
        lon = _dms(gps["GPSLongitude"], gps.get("GPSLongitudeRef", "E"))
        alt = _num(gps.get("GPSAltitude")) if gps.get("GPSAltitude") is not None else None
        job.log(f"[+] GPS coordinates present in the file  {lat:.6f}, {lon:.6f}  (written by the device or an app; "
                f"they can be wrong or edited)", "ok")
        job.map(lat, lon, f"{lat:.5f}, {lon:.5f} (coordinates in the file)")
        job.hit("location", f"{lat:.4f}, {lon:.4f}", f"{lat:.6f},{lon:.6f}",
                url=f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=18/{lat}/{lon}", meta={"lat": lat, "lon": lon,
                                                                                                    "from": "EXIF GPS"})
        job.table("Coordinates in the file", [["Latitude", f"{lat:.6f}"], ["Longitude", f"{lon:.6f}"],
                                              ["Altitude", f"{alt:.0f} m" if alt else None],
                                              ["GPS time (UTC per EXIF)", f"{_fmt(gps.get('GPSDateStamp', ''))} {_fmt(gps.get('GPSTimeStamp', ''))}".strip() or None],
                                              ["Address", "not looked up automatically: use the OpenStreetMap link below"]])
        job.links("Location", [
            {"label": "Google Maps", "url": f"https://www.google.com/maps?q={lat},{lon}"},
            {"label": "Street View", "url": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}"},
            {"label": "OpenStreetMap", "url": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=18/{lat}/{lon}"},
        ])
    else:
        job.log("[-] no GPS coordinates in this file", "dim")
    job.check()

    # -- Error level analysis ---------------------------------------------------------------
    try:
        rgb = img.convert("RGB")
        buf = io.BytesIO()
        rgb.save(buf, "JPEG", quality=90)
        diff = ImageChops.difference(rgb, Image.open(io.BytesIO(buf.getvalue())))
        peak = max(hi for _, hi in diff.getextrema()) or 1
        ela = ImageEnhance.Brightness(diff).enhance(min(40.0, 255.0 / peak))
        ela.thumbnail((1200, 1200))
        out = io.BytesIO()
        ela.save(out, "PNG")
        key = store(out.getvalue(), "image/png")
        job.image("Error level analysis (visualisation)", f"/media/{key}",
                  "Shows how areas react to re-compression. Uneven brightness can come from editing, but also from text, "
                  "edges, resizing or earlier saves: a hint to look closer, never a proof of retouching.")
        job.log("[+] error level analysis rendered (a visual aid, not a verdict)", "ok")
    except Exception as error:
        job.log(f"[~] ELA skipped: {error}", "warn")

    job.links("Reverse image search (upload the photo there)", [
        {"label": "Google Lens", "url": "https://lens.google.com/"},
        {"label": "Yandex Images", "url": "https://yandex.com/images/"},
        {"label": "Bing Visual", "url": "https://www.bing.com/visualsearch"},
        {"label": "TinEye", "url": "https://tineye.com/"},
        {"label": "GeoSpy (AI geoloc)", "url": "https://geospy.ai/"},
    ])
    job.links("Face search (upload the photo there; PimEyes needs an account for full results)", [
        {"label": "PimEyes", "url": "https://pimeyes.com/en"},
    ])
