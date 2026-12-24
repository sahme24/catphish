"""Makes a picture look like a screenshot taken just now, the way an iPhone
saves one: python screenshot.py toll.jpg out.png. The simulator can't take
one into Photos by itself."""

import sys
from datetime import datetime, timezone

from PIL import Image, PngImagePlugin

EXIF, TAKEN, OFFSET, COMMENT = 0x8769, 0x9003, 0x9011, 0x9286

source, target = sys.argv[1:]
now = datetime.now(timezone.utc)
exif = Image.Exif()
exif[0x0132] = now.strftime("%Y:%m:%d %H:%M:%S")    # without a first entry Pillow drops the rest
details = exif.get_ifd(EXIF)
details[TAKEN] = now.strftime("%Y:%m:%d %H:%M:%S")
details[OFFSET] = "+00:00"
details[COMMENT] = b"ASCII\0\0\0Screenshot"
more = PngImagePlugin.PngInfo()
more.add_itxt("XML:com.adobe.xmp", """<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF
 xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about=""
 xmlns:exif="http://ns.adobe.com/exif/1.0/"><exif:UserComment><rdf:Alt><rdf:li xml:lang="x-default">Screenshot</rdf:li>
</rdf:Alt></exif:UserComment></rdf:Description></rdf:RDF></x:xmpmeta>""")
Image.open(source).save(target, exif=exif, pnginfo=more)
