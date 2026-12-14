#!/usr/bin/env python3
"""Draws VaultCtrl's app icon: a blue shield with a keyhole on the dark Ctrl launcher tile.
   python3 -I scripts/make-icon.py data/icons/com.vknxworks.VaultCtrl.png"""
import sys
from PIL import Image, ImageDraw, ImageFilter
S = 1024
out = sys.argv[1]
top, bot = (0x3A, 0x3C, 0x42), (0x23, 0x24, 0x28)
tile = Image.new('RGBA', (S, S))
d = ImageDraw.Draw(tile)
for y in range(S):
    f = y / (S - 1)
    d.line([(0, y), (S, y)], fill=tuple(round(top[i] + (bot[i] - top[i]) * f) for i in range(3)) + (255,))
def P(x, y):
    return (x * S, y * S)
# The shield: flat top with rounded shoulders, sides curving into a point.
def shield(cx, top_y, w, h):
    pts = []
    import math
    for i in range(0, 101):
        t = i / 100
        # right half from the top centre to the tip, a superellipse-ish curve
        x = cx + (w / 2) * (1 - t ** 2.2)
        y = top_y + h * t
        pts.append((x, y))
    left = [(2 * cx - x, y) for x, y in reversed(pts)]
    return [(cx, top_y)] + pts + left
outline = shield(0.5 * S, 0.17 * S, 0.62 * S, 0.70 * S)
shadow = Image.new('RGBA', (S, S), (0, 0, 0, 0))
ImageDraw.Draw(shadow).polygon([(x + 16, y + 24) for x, y in outline], fill=(0, 0, 0, 120))
tile.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(28)))
grad = Image.new('RGBA', (S, S))
gd = ImageDraw.Draw(grad)
a, b = (0x93, 0xC5, 0xFD), (0x25, 0x63, 0xEB)
for y in range(S):
    f = min(1, max(0, (y - 0.17 * S) / (0.70 * S)))
    gd.line([(0, y), (S, y)], fill=tuple(round(a[i] + (b[i] - a[i]) * f) for i in range(3)) + (255,))
mask = Image.new('L', (S, S), 0)
ImageDraw.Draw(mask).polygon(outline, fill=255)
layer = Image.new('RGBA', (S, S), (0, 0, 0, 0))
layer.paste(grad, (0, 0), mask)
# A darker right half, like a folded crest.
half = Image.new('L', (S, S), 0)
ImageDraw.Draw(half).polygon([(x, y) for x, y in outline if x >= 0.5 * S - 1] + [(0.5 * S, 0.87 * S)], fill=70)
dark = Image.new('RGBA', (S, S), (0x1E, 0x3A, 0x8A, 255))
layer.paste(dark, (0, 0), Image.composite(half, Image.new('L', (S, S), 0), mask))
ld = ImageDraw.Draw(layer)
# The keyhole.
ld.ellipse([P(0.435, 0.38), P(0.565, 0.51)], fill=(0x0F, 0x17, 0x2A, 255))
ld.polygon([P(0.468, 0.47), P(0.532, 0.47), P(0.555, 0.66), P(0.445, 0.66)], fill=(0x0F, 0x17, 0x2A, 255))
tile.alpha_composite(layer)
m = Image.new('L', (S, S), 0)
ImageDraw.Draw(m).rounded_rectangle([0, 0, S - 1, S - 1], radius=58 * 4, fill=255)
tile.putalpha(m)
tile.resize((256, 256), Image.LANCZOS).save(out)
