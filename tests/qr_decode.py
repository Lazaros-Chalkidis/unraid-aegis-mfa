#!/usr/bin/env python3
# ============================================================================
# AEGIS MFA
# Copyright (C) 2026-27 Lazaros Chalkidis
# License: GPLv3
# =========================================================================

import json, sys, tempfile, os, re

try:
    import numpy as np
except ImportError:
    print("qr_decode: numpy not available, skipping cross-check")
    sys.exit(2)

try:
    import zxingcpp
except ImportError:
    zxingcpp = None
try:
    import cv2
except ImportError:
    cv2 = None
if zxingcpp is None and cv2 is None:
    print("qr_decode: no decoder available, skipping cross-check")
    sys.exit(2)
if zxingcpp is None and tuple(int(n) for n in re.findall(r'\d+', cv2.__version__)[:2]) < (4, 6):
    print("qr_decode: opencv " + cv2.__version__ + " is older than 4.6, skipping cross-check")
    sys.exit(2)

path = os.path.join(tempfile.gettempdir(), 'aegis_qr_dump.json')
if not os.path.exists(path):
    print("qr_decode: no dump found, run tests/qr.test.php first")
    sys.exit(1)

cases = json.load(open(path))
quiet = 4
scale = 8


def render(mat):
    n = len(mat)
    dim = (n + 2 * quiet) * scale
    img = np.full((dim, dim), 255, np.uint8)
    for r in range(n):
        for col in range(n):
            if mat[r][col] == '1':
                y = (r + quiet) * scale
                x = (col + quiet) * scale
                img[y:y + scale, x:x + scale] = 0
    return img


def read(mat):
    img = render(mat)
    if zxingcpp is not None:
        res = zxingcpp.read_barcode(img)
        return res.text if res is not None else ''
    a = quiet * scale
    b = a + len(mat) * scale
    return cv2.QRCodeDetector().decode(img, np.float32([[[a, a], [b, a], [b, b], [a, b]]]))[0]


print("qr_decode: using " + ("zxing-cpp" if zxingcpp is not None else "opencv"))
fails = 0
for name, c in cases.items():
    got = read(c['matrix'])
    ok = got == c['data']
    print(f"  [{'OK ' if ok else 'FAIL'}] {name}")
    if not ok:
        fails += 1
        print(f"        want: {c['data']!r}")
        print(f"        got:  {got!r}")

print("\nqr_decode: ALL DECODED OK" if fails == 0 else f"\nqr_decode: {fails} FAILED")
sys.exit(0 if fails == 0 else 1)
