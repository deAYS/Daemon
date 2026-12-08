"""Read the GPS position and camera serial number from JPEG and PNG files."""
from __future__ import annotations

import struct

GPS_IFD = 0x8825
EXIF_IFD = 0x8769
BODY_SERIAL = 0xA431


def read_photo_metadata(data):
    """Return {"gps": (lat, lon), "serial": str}, with only the keys that were found."""
    tiff = _find_tiff(data)
    if not tiff:
        return {}
    try:
        return _parse_tiff(tiff)
    except (struct.error, IndexError, KeyError, ValueError):
        return {}


def _find_tiff(data):
    if data[:2] == b"\xff\xd8":
        pos = 2
        while pos + 4 <= len(data) and data[pos] == 0xFF:
            marker = data[pos + 1]
            if marker == 0xFF:  # fill byte before the real marker
                pos += 1
                continue
            if marker == 0xDA:  # start of image data, no metadata after this
                return None
            length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
            segment = data[pos + 4:pos + 2 + length]
            if marker == 0xE1 and segment[:6] == b"Exif\0\0":
                return segment[6:]
            pos += 2 + length
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        pos = 8
        while pos + 8 <= len(data):
            length, kind = struct.unpack(">I4s", data[pos:pos + 8])
            if kind == b"eXIf":
                return data[pos + 8:pos + 8 + length]
            pos += 12 + length
    return None


def _parse_tiff(tiff):
    order = {b"II": "<", b"MM": ">"}[tiff[:2]]

    def u16(at):
        return struct.unpack(order + "H", tiff[at:at + 2])[0]

    def u32(at):
        return struct.unpack(order + "I", tiff[at:at + 4])[0]

    def entries(ifd):
        # tag -> (count, offset of the 4-byte value field)
        return {u16(ifd + 2 + 12 * i): (u32(ifd + 6 + 12 * i), ifd + 10 + 12 * i) for i in range(u16(ifd))}

    def text(entry):
        count, at = entry
        start = at if count <= 4 else u32(at)
        return tiff[start:start + count].split(b"\0")[0].decode("ascii", "replace").strip()

    def rationals(entry):
        count, at = entry
        start = u32(at)
        values = []
        for i in range(count):
            num, den = struct.unpack(order + "II", tiff[start + 8 * i:start + 8 * i + 8])
            values.append(num / den if den else 0.0)
        return values

    meta = {}
    ifd0 = entries(u32(4))
    if GPS_IFD in ifd0:
        gps = entries(u32(ifd0[GPS_IFD][1]))
        if all(tag in gps for tag in (1, 2, 3, 4)):
            lat = _degrees(rationals(gps[2]), text(gps[1]))
            lon = _degrees(rationals(gps[4]), text(gps[3]))
            if lat or lon:
                meta["gps"] = (lat, lon)
    if EXIF_IFD in ifd0:
        details = entries(u32(ifd0[EXIF_IFD][1]))
        if BODY_SERIAL in details:
            serial = text(details[BODY_SERIAL])
            if serial:
                meta["serial"] = serial
    return meta


def _degrees(values, ref):
    d, m, s = (values + [0.0, 0.0, 0.0])[:3]
    value = d + m / 60 + s / 3600
    return -value if ref.upper() in ("S", "W") else value
