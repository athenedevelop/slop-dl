#!/usr/bin/env python3
import argparse
import base64
import hashlib
import html
import json
import os
import re
import sys
from urllib.parse import urljoin, urlparse

import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__version__ = "0.1.0"

CDN_URL = "https://d2lwuy8qc234o3.cloudfront.net/1/clip/{}.m4a"
RIGHTS_URL = "https://suno.com/a/api/mango/rights"
SONG_URL = "https://suno.com/song/{}"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
VALID_HOSTS = ("suno.com", "suno.ai")


class SlopError(Exception):
    pass


def log(msg, quiet=False):
    if not quiet:
        print(msg, file=sys.stderr)

def _is_suno(host):
    host = (host or "").lower()
    return any(host == h or host.endswith("." + h) for h in VALID_HOSTS)


def _uuid_from_path(path):
    m = UUID_RE.search(path)
    return m.group(0).lower() if m else None


def resolve_clip_id(url, session, verbose=False, max_hops=6):
    url = url.strip()
    if UUID_RE.fullmatch(url):
        return url.lower()

    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if not _is_suno(parsed.hostname):
        raise SlopError(f"not a suno.com URL: {url}")

    cid = _uuid_from_path(parsed.path)
    if cid:
        return cid

    current = url
    for hop in range(max_hops):
        r = session.get(current, allow_redirects=False, timeout=20)
        loc = r.headers.get("Location")
        if verbose:
            log(f"[resolve] {r.status_code} {current} -> {loc}")
        if loc:
            current = urljoin(current, loc)
            cid = _uuid_from_path(urlparse(current).path)
            if cid:
                return cid
            continue
        # workaround if redirect is missing
        m = re.search(r'(?:canonical|og:url)["\'][^>]*?(?:href|content)=["\']([^"\']+)', r.text or "")
        if m:
            cid = _uuid_from_path(m.group(1))
            if cid:
                return cid
        break
    raise SlopError(f"could not find a clip id in {url}")


def fetch_rights(session, clip_id, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = {"content_params": {"content_id": clip_id, "content_type": "clip"}}
    r = session.post(RIGHTS_URL, data=json.dumps(body), headers=headers, timeout=20)
    if r.status_code != 200:
        raise SlopError(f"rights request failed: HTTP {r.status_code} {r.text[:200]}")
    try:
        data = r.json()
    except ValueError:
        raise SlopError("rights response was not JSON")
    if not data.get("key") or not data.get("iv"):
        raise SlopError(f"rights response has no key/iv: {data}")
    return data


def _unwrap(kek, wrapped_b64, aad):
    raw = base64.b64decode(wrapped_b64)
    for nonce, ct in ((raw[:12], raw[12:]), (raw[-12:], raw[:-12])):
        try:
            return AESGCM(kek).decrypt(nonce, ct, aad)
        except Exception:
            continue
    return None


def derive_key_iv(rights, clip_id, token=None):
    secrets = [s for s in (rights.get("glt"), token) if s]
    if not secrets:
        raise SlopError("no secret available: response has empty 'glt'. you can pass an access token with --token or SUNO_TOKEN")
    aad = clip_id.encode()
    for secret in secrets:
        kek = hashlib.sha256(secret.encode()).digest()
        key = _unwrap(kek, rights["key"], aad)
        iv = _unwrap(kek, rights["iv"], aad)
        if key and iv:
            return key, iv
    raise SlopError("could not unwrap content key (wrong token or clip id)")


def fetch_title(session, clip_id):
    try:
        r = session.get(SONG_URL.format(clip_id), timeout=20)
        m = re.search(r'property=["\']og:title["\'][^>]*content=["\']([^"\']+)', r.text) or \
            re.search(r'content=["\']([^"\']+)["\'][^>]*property=["\']og:title', r.text)
        if m:
            title = html.unescape(m.group(1))
            title = re.sub(r"\s*\|\s*Suno\s*$", "", title)
            return title.strip() or None
    except requests.RequestException:
        pass
    return None


def sanitize(name):
    name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name).strip(" .")
    return name[:150] or "untitled"


def build_filename(template, clip_id, title):
    out = template % {"id": clip_id, "title": sanitize(title or clip_id), "ext": "m4a"}
    return out


def download_clip(session, clip_id, key, iv, outfile, quiet=False):
    r = session.get(CDN_URL.format(clip_id), stream=True, timeout=30)
    if r.status_code != 200:
        raise SlopError(f"CDN download failed: HTTP {r.status_code}")
    total = int(r.headers.get("Content-Length") or 0)
    dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    part = outfile + ".part"
    done = 0
    first = True
    os.makedirs(os.path.dirname(os.path.abspath(outfile)), exist_ok=True)
    with open(part, "wb") as f:
        for chunk in r.iter_content(65536):
            if not chunk:
                continue
            plain = dec.update(chunk)
            if first:
                first = False
                if plain[4:8] != b"ftyp":
                    log("[warn] output has no MP4 header! key/iv may be wrong", quiet)
            f.write(plain)
            done += len(chunk)
            if not quiet and total:
                sys.stderr.write(f"\r[download] {done / total * 100:5.1f}% of {total / 1048576:.2f} MiB")
                sys.stderr.flush()
        f.write(dec.finalize())
    if not quiet:
        sys.stderr.write("\n")
    os.replace(part, outfile)
    return done


def process(url, args, session):
    q = args.quiet
    log(f"[suno] {url}", q)
    clip_id = resolve_clip_id(url, session, args.verbose)
    log(f"[suno] clip id: {clip_id}", q)

    if args.get_url:
        print(CDN_URL.format(clip_id))
        return

    title = None if args.no_meta or "%(title)s" not in args.output else fetch_title(session, clip_id)
    outfile = build_filename(args.output, clip_id, title)

    if os.path.exists(outfile) and not args.overwrite:
        log(f"[skip] {outfile} already exists (use --overwrite)", q)
        return

    rights = fetch_rights(session, clip_id, args.token)
    key, iv = derive_key_iv(rights, clip_id, args.token)
    log("[suno] content key unwrapped", q)

    size = download_clip(session, clip_id, key, iv, outfile, q)
    log(f"[done] {outfile} ({size / 1048576:.2f} MiB)", q)
    if args.print_json:
        print(json.dumps({"id": clip_id, "title": title, "file": outfile, "bytes": size}))


def main(argv=None):
    p = argparse.ArgumentParser(prog="slop-dl", description="Download Suno clips.")
    p.add_argument("urls", nargs="*", help="song URL, share URL or clip UUID")
    p.add_argument("-a", "--batch-file", help="file with one URL per line")
    p.add_argument("-o", "--output", default="%(title)s [%(id)s].%(ext)s",
                   help="output template: %%(id)s %%(title)s %%(ext)s")
    p.add_argument("--token", default=os.environ.get("SUNO_TOKEN"),
                   help="access token used for the rights request / unwrap (or env SUNO_TOKEN)")
    p.add_argument("-g", "--get-url", action="store_true", help="only print the CDN URL")
    p.add_argument("--no-meta", action="store_true", help="do not fetch the song title")
    p.add_argument("--overwrite", action="store_true", help="overwrite existing files")
    p.add_argument("-j", "--print-json", action="store_true", help="print a JSON line per download")
    p.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"slop-dl {__version__}")
    args = p.parse_args(argv)

    urls = list(args.urls)
    if args.batch_file:
        with open(args.batch_file) as f:
            urls += [l.strip() for l in f if l.strip() and not l.startswith("#")]
    if not urls:
        p.error("no URLs given")

    session = requests.Session()
    session.headers["User-Agent"] = UA

    failed = 0
    for url in urls:
        try:
            process(url, args, session)
        except (SlopError, requests.RequestException) as e:
            failed += 1
            print(f"ERROR: {url}: {e}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
