"""Overlay only the public signing keys of providers participating in a rollover."""

import http.client
import json
import re
import time
import ssl
import os
import subprocess
import storage

PATH = re.compile(r"/application/o/([-A-Za-z0-9_]+)/jwks/")
CACHE_SECONDS = 30


def combine(live, rows):
    keys = list(live.get("keys", []))
    accepted = {k["kid"]: k for k in keys if k.get("use") == "sig"}
    # Walk newest first to preserve overlapping windows during successive rotations.
    for old, new in rows:
        if not any(
            k["kid"] in accepted and accepted[k["kid"]] == k for k in (old, new)
        ):
            continue
        for k in (old, new):
            if k["kid"] not in accepted:
                keys.append(k)
                accepted[k["kid"]] = k
    return dict(live, keys=keys) if keys else live


def serve(handler, slug):
    conn = http.client.HTTPConnection("127.0.0.1", 9000, timeout=5)
    try:
        conn.request("GET", f"/application/o/{slug}/jwks/")
        res = conn.getresponse()
        if res.status != 200:
            return handler.reply(res.status, {})
        live = json.load(res)
    finally:
        conn.close()
    with storage.connect() as db:
        rows = db.execute(
            """SELECT retiring,incoming,extract(epoch from until_at-now()) FROM cert_overlap
            WHERE slug=%s AND until_at>now() ORDER BY event DESC""",
            (slug,),
        ).fetchall()
    ttl = min([CACHE_SECONDS] + [max(0, int(row[2])) for row in rows])
    raw = json.dumps(combine(live, [row[:2] for row in rows])).encode()
    handler.send_response(200)
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header(
        "Cache-Control", f"public, max-age={ttl}, must-revalidate"
    )
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


# Get the exact public representation, including kid, from the installed authentik.
# The prospective key is an unsaved ORM instance.
STAGE = """
import json,sys
from authentik.root.setup import setup
setup()
import django
django.setup()
from authentik.core.models import Application
from authentik.crypto.models import CertificateKeyPair, generate_key_id
from authentik.providers.oauth2.views.jwks import JWKSView
from authentik.providers.oauth2.models import OAuth2Provider
from authentik.lib.utils.time import timedelta_from_string
name,cert,key=json.load(sys.stdin)
current=CertificateKeyPair.objects.get(name=name)
candidate=CertificateKeyPair(certificate_data=cert,key_data=key,kid=generate_key_id(key))
apps=[]
for p in OAuth2Provider.objects.filter(signing_key=current):
    for slug in Application.objects.filter(provider_id=p.pk).values_list("slug",flat=True):
        apps.append([slug,int(timedelta_from_string(p.access_token_validity).total_seconds())])
print("CUBE_JWKS="+json.dumps([apps,JWKSView.get_jwk_for_key(current,"sig"),JWKSView.get_jwk_for_key(candidate,"sig")]))
"""


def discover(pair):
    from pki import NAMES

    p = subprocess.run(
        ["docker", "compose", "-p", "auth", "exec", "-T", "server", "python", "-c", STAGE],
        input=json.dumps([NAMES["oidc"], *pair]),
        text=True,
        capture_output=True,
        check=True,
        timeout=40,
    )
    return json.loads(
        next(
            s.split("=", 1)[1]
            for s in p.stdout.splitlines()
            if s.startswith("CUBE_JWKS=")
        )
    )


def check(slug, old, new, host, switched):
    import jwt

    client = http.client.HTTPSConnection(
        host, timeout=5, context=ssl.create_default_context()
    )
    try:
        client.request("GET", f"/application/o/{slug}/jwks/")
        response = client.getresponse()
        if response.status != 200:
            raise RuntimeError("JWKS endpoint")
        keys = [k for k in json.load(response)["keys"] if k.get("use") == "sig"]
        if old not in keys or new not in keys or keys[0] != (new if switched else old):
            raise RuntimeError("JWKS transition")
        for k in (new, old):
            jwt.PyJWK.from_dict(k)
    finally:
        client.close()


def publish(seq, pair, ip):
    apps, old, new = discover(pair)
    if not apps or old["kid"] == new["kid"]:
        raise RuntimeError("no OIDC providers")
    with storage.connect() as db:
        for slug, ttl in apps:
            if not PATH.fullmatch("/application/o/" + slug + "/jwks/") or ttl < 1:
                raise ValueError("OIDC provider")
            db.execute(
                """INSERT INTO cert_overlap VALUES(%s,%s,%s,%s,now()+interval '1 hour',%s)""",
                (seq, slug, json.dumps(old), json.dumps(new), ttl + 300),
            )
    verify(seq, ip, False)
    time.sleep(CACHE_SECONDS + 2)


def verify(seq, ip, switched):
    host = (
        "id" + os.environ["CUBE_HOST_SUFFIX"] + "." + os.environ["CUBE_INTERNAL_DOMAIN"]
    )
    with storage.connect() as db:
        rows = db.execute(
            "SELECT slug,retiring,incoming FROM cert_overlap WHERE event=%s", (seq,)
        ).fetchall()
    if not rows:
        raise RuntimeError("missing JWKS")
    for slug, old, new in rows:
        for endpoint in (ip, host):
            check(slug, old, new, endpoint, switched)
    if switched:
        with storage.connect() as db:
            db.execute(
                "UPDATE cert_overlap SET until_at=now()+lifetime*interval '1 second' WHERE event=%s",
                (seq,),
            )
