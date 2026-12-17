"""Build the public files of living-topology.org.

Usage, from the repository root:  python3 -I site/build_public.py OUTPUT_DIR [--require-exiftool]

Writes OUTPUT_DIR/html (the files the server serves), OUTPUT_DIR/README.md, OUTPUT_DIR/LICENSE (GNU AGPL-3.0, for the
code), OUTPUT_DIR/LICENSE-CC-BY-SA-4.0.txt (for the texts, data and media) and OUTPUT_DIR/site/build_public.py (this
file, so that the build is public with what it builds). The publishing workflow copies OUTPUT_DIR into the public
repository living-topology/living-topology.org, which the server pulls.

Only files on the allow-list are copied, and only from site/public/ and site/licences/. The build then refuses
(exits with REFUSED and a list) if anything in the output:
  - is a kind of file not allowed yet (by its extension);
  - is an image carrying metadata: EXIF (camera, time, GPS position, compass heading), XMP, IPTC, comments or text
    chunks; or an SVG carrying editor metadata or file paths. Checked byte by byte here, and by ExifTool as well
    when it is installed (--require-exiftool makes it compulsory; the workflows use it);
  - contains a term from site/publication_denylist.txt (private; never published);
  - names a place or a person held back until the acknowledgement of whose land it is, and the founding pages, are
    published (site/held_terms.txt, private: coordinator/sites.md in macro-symbiosis, the Indigenous-territory norm);
  - looks like a secret, a private path, an email address, or a precise position (decimal degrees).
This file is code of the macro-symbiosis project, under the GNU Affero General Public License v3.0 (see LICENSE)."""
import json, os, re, shutil, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SOURCES = ("site/public/", "site/licences/", "site/build_public.py", "site/public_readme.md")
WITHHELD = ("attunement/", "commons/", "fieldwork/", "infrastructure/", ".github/",
            "site/publication_denylist.txt", "site/held_terms.txt")

# (source in this repository, destination in OUTPUT_DIR). Add a file here only when it is approved for publication.
ALLOW = [
    ("site/public/index.html", "html/index.html"),
    ("site/public/404.html", "html/404.html"),
    ("site/public/style.css", "html/style.css"),
    ("site/public/robots.txt", "html/robots.txt"),
    ("site/public/licence/index.html", "html/licence/index.html"),
    ("site/licences/AGPL-3.0.txt", "html/licence/agpl-3.0.txt"),
    ("site/licences/CC-BY-SA-4.0.txt", "html/licence/cc-by-sa-4.0.txt"),
    ("site/licences/AGPL-3.0.txt", "LICENSE"),
    ("site/licences/CC-BY-SA-4.0.txt", "LICENSE-CC-BY-SA-4.0.txt"),
    ("site/public_readme.md", "README.md"),
    ("site/build_public.py", "site/build_public.py"),
]

TEXT_TYPES = {".html", ".css", ".txt", ".md", ".py", ".svg", ".json", ".js"}
IMAGE_TYPES = {".png", ".jpg", ".jpeg", ".webp", ".ico"}
ALLOWED_TYPES = TEXT_TYPES | IMAGE_TYPES | {""}          # "" = LICENSE

# Patterns written so that this file, which is itself published and scanned, does not match them.
SECRETS = [r"-----BEGIN [A-Z ]*PRIVATE" r" KEY-----", r"\bgh[pousr]_[A-Za-z0-9]{30,}", r"\bgithub_pat_[A-Za-z0-9_]{30,}",
           r"x-access-token:[^@\s]{8,}", r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{50,}", r"\$6\$[^$\s]+\$[./A-Za-z0-9]{40,}",
           r"\bAKIA[0-9A-Z]{16}\b", r"\bsk-[A-Za-z0-9-]{20,}"]
PRIVATE_PATHS = [r"/home/[a-z]", r"/srv/medi[a]", r"/etc/letsencryp[t]", r"\bmedia@living-topology", r"\boriginals/20\d\d"]
EMAIL = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
POSITION = [r"(?<![\d.])-?\d{1,3}\.\d{4,}\s*[,;]\s*-?\d{1,3}\.\d{4,}",      # a pair of decimal degrees
            r"(?<![\d.])4[12]\.\d{4,}", r"(?<![\d.])-7[0-3]\.\d{4,}"]       # this region's latitudes, longitudes
IMAGE_MARKERS = [b"Exif\x00\x00", b"<x:xmpmeta", b"http://ns.adobe.com/xap/1.0/", b"Photoshop 3.0\x00", b"8BIM"]
SVG_MARKERS = ["<metadata", "<rdf:RDF", "sodipodi:docname", "inkscape:export-filename", "xmlns:dc="]
EXIFTOOL_GROUPS = {"EXIF", "XMP", "IPTC", "MakerNotes", "Photoshop", "FlashPix", "QuickTime"}
EXIFTOOL_HARMLESS = {"File", "ExifTool", "System", "ICC_Profile"}   # file system facts; a colour profile's own labels
EXIFTOOL_TAGS = re.compile(r"GPS|Make|Model|Serial|Lens|Software|Artist|Author|Creator|Owner|DateTimeOriginal|"
                           r"CreateDate|Comment|Location|City|Country|Keywords|Description|Title|Copyright", re.I)


def terms(name):
    path = os.path.join(ROOT, "site", name)
    return [l.strip() for l in open(path, encoding="utf-8") if l.strip() and not l.lstrip().startswith("#")]


def jpeg_problems(b):
    if b[:2] != b"\xff\xd8":
        return ["not a JPEG file"]
    out, i = [], 2
    while i + 4 <= len(b):
        if b[i] != 0xFF:
            return out + ["malformed JPEG segment"]
        while i < len(b) and b[i] == 0xFF:
            i += 1
        m = b[i]; i += 1
        if m == 0xD9 or 0xD0 <= m <= 0xD7 or m == 0x01:
            continue
        seg_len = int.from_bytes(b[i:i + 2], "big"); seg = b[i + 2:i + seg_len]; i += seg_len
        if m == 0xDA:
            break
        allowed = ((m == 0xE0 and seg[:5] in (b"JFIF\x00", b"JFXX\x00")) or (m == 0xE2 and seg[:12] == b"ICC_PROFILE\x00")
                   or (m == 0xEE and seg[:5] == b"Adobe"))
        if m == 0xFE:
            out.append("JPEG comment")
        elif 0xE0 <= m <= 0xEF and not allowed:
            out.append(f"JPEG metadata segment APP{m - 0xE0} ({seg[:12]!r})")
    if b.find(b"\xff\xd8\xff", 2) != -1:
        out.append("a second image embedded in the file (thumbnail or multi-picture data)")
    return out


def png_problems(b):
    if b[:8] != b"\x89PNG\r\n\x1a\n":
        return ["not a PNG file"]
    out, i = [], 8
    while i + 8 <= len(b):
        n = int.from_bytes(b[i:i + 4], "big"); kind = b[i + 4:i + 8].decode("latin-1"); i += 12 + n
        if kind in ("eXIf", "tEXt", "zTXt", "iTXt"):
            out.append(f"PNG metadata chunk {kind}")
        if kind == "IEND":
            break
    return out


def webp_problems(b):
    if b[:4] != b"RIFF" or b[8:12] != b"WEBP":
        return ["not a WebP file"]
    out, i = [], 12
    while i + 8 <= len(b):
        kind = b[i:i + 4].decode("latin-1"); n = int.from_bytes(b[i + 4:i + 8], "little"); i += 8 + n + (n & 1)
        if kind in ("EXIF", "XMP "):
            out.append(f"WebP metadata chunk {kind.strip()}")
    return out


def image_problems(path, ext):
    b = open(path, "rb").read()
    out = {".jpg": jpeg_problems, ".jpeg": jpeg_problems, ".png": png_problems, ".webp": webp_problems}.get(ext, lambda _: [])(b)
    out += [f"metadata marker {m!r}" for m in IMAGE_MARKERS if m in b]
    return out


def exiftool_problems(path):
    r = subprocess.run(["exiftool", "-j", "-G0", "-a", "-u", path], capture_output=True, text=True)
    if r.returncode not in (0, 1):
        return [f"exiftool failed: {r.stderr.strip()[:200]}"]
    out = []
    for key in json.loads(r.stdout or "[{}]")[0]:
        group, _, tag = key.partition(":")
        if tag and group not in EXIFTOOL_HARMLESS and (group in EXIFTOOL_GROUPS or EXIFTOOL_TAGS.search(tag)):
            out.append(f"exiftool: {key}")
    return out


def scan(out, require_exiftool=False):
    deny = terms("publication_denylist.txt")
    held = terms("held_terms.txt")
    checks = [(re.compile("|".join(re.escape(t) for t in deny), re.I), "denylisted term")] if deny else []
    if held:
        checks.append((re.compile(r"\b(?:" + "|".join(re.escape(t) for t in held) + r")\b", re.I),
                       "held until the acknowledgement and the founding pages"))
    checks += [(re.compile("|".join(SECRETS)), "looks like a secret"), (re.compile("|".join(PRIVATE_PATHS)), "private path"),
               (re.compile(EMAIL), "email address"), (re.compile("|".join(POSITION)), "precise position")]
    have_exiftool = shutil.which("exiftool") is not None
    if require_exiftool and not have_exiftool:
        sys.exit("REFUSED: --require-exiftool given, and exiftool is not installed")
    hits = []
    for dirpath, _, files in os.walk(out):
        for f in sorted(files):
            path = os.path.join(dirpath, f)
            rel = os.path.relpath(path, out)
            ext = os.path.splitext(f)[1].lower()
            if ext not in ALLOWED_TYPES:
                hits.append(f"{rel}: kind of file not allowed yet ({ext})")
                continue
            if ext in IMAGE_TYPES:
                hits += [f"{rel}: {p}" for p in image_problems(path, ext)]
                if have_exiftool:
                    hits += [f"{rel}: {p}" for p in exiftool_problems(path)]
                continue
            try:
                text = open(path, encoding="utf-8").read()
            except UnicodeDecodeError:
                hits.append(f"{rel}: not UTF-8 text")
                continue
            for pattern, why in checks:
                hits += [f"{rel}: {why}: {m.group(0)!r}" for m in pattern.finditer(text)]
            if ext == ".svg":
                hits += [f"{rel}: SVG metadata {m!r}" for m in SVG_MARKERS if m in text]
    if hits:
        sys.exit("REFUSED:\n" + "\n".join(hits))
    return have_exiftool


def main(out, require_exiftool=False):
    for src, _ in ALLOW:
        if src.startswith(WITHHELD) or not src.startswith(SOURCES):
            sys.exit(f"REFUSED: source outside the public sources: {src}")
    # OUTPUT_DIR is deleted before the build: refuse any directory that is, contains, or lies above the repository,
    # or that holds a git repository of its own.
    real_out, real_root = os.path.realpath(out), os.path.realpath(ROOT)
    if (real_out == real_root or real_root.startswith(real_out + os.sep)
            or os.path.exists(os.path.join(real_out, ".git"))):
        sys.exit(f"REFUSED: OUTPUT_DIR {out!r} is or contains a repository; give a separate, disposable directory")
    if os.path.exists(out):
        shutil.rmtree(out)
    for src, dst in ALLOW:
        os.makedirs(os.path.dirname(os.path.join(out, dst)) or out, exist_ok=True)
        shutil.copyfile(os.path.join(ROOT, src), os.path.join(out, dst))
    have_exiftool = scan(out, require_exiftool)
    print(f"built {len(ALLOW)} allow-listed files into {out} (metadata scan: bytes" + (" and exiftool)" if have_exiftool else " only)"))


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        sys.exit(__doc__)
    main(args[0], "--require-exiftool" in sys.argv[1:])
