"""Dedicated confidential OIDC client. Only opaque host-bound handles reach the browser."""

import base64, hashlib, hmac, http.client, os, secrets
from contextlib import closing
from functools import lru_cache
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, urlencode
from uuid import UUID

import jwt, requests
import storage

FLOW = "__Host-cube-flow"
SESSION = "__Host-cube-portal"


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def read_cookie(raw, name):
    value = SimpleCookie(raw).get(name)
    if not value:
        raise PermissionError
    return digest(value.value)


def redirect(handler, url, key, value, ttl):
    handler.send_response(303)
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Location", url)
    handler.send_header(
        "Set-Cookie",
        f"{key}={value}; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age={ttl}",
    )
    if key == SESSION:
        handler.send_header(
            "Set-Cookie", f"{FLOW}=; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
        )
    handler.end_headers()


def destination(value):
    if (
        len(value) > 1024
        or not value.isascii()
        or not value.isprintable()
        or "\\" in value
        or value.startswith("//")
    ):
        return "/"
    parsed = urlsplit(value)
    return (
        value
        if not parsed.scheme and not parsed.netloc and parsed.path in ("/", "/admin/")
        else "/"
    )


def credential(name):
    return (Path(os.environ["CREDENTIALS_DIRECTORY"]) / name).read_text().strip()


@lru_cache(maxsize=2)
def jwks(issuer):
    return jwt.PyJWKClient(issuer + "jwks/", timeout=5)


def handle(handler, internal):
    host = handler.headers["Host"]
    origin = "https://" + host
    idp = origin.replace("://portal", "://id", 1)
    backend = "https://" + internal.replace("portal", "id", 1)
    callback = origin + "/oidc/callback"
    path = urlsplit(handler.path)
    params = parse_qs(path.query)
    token = secrets.token_urlsafe(32)
    if path.path == "/oidc/login":
        target = destination(params.get("next", ["/"])[0])
        state, nonce, verifier = [secrets.token_urlsafe(32) for _ in range(3)]
        with storage.connect() as db:
            db.execute("DELETE FROM portal_flows WHERE expires<=now()")
            db.execute("DELETE FROM portal_sessions WHERE expires<=now()")
            db.execute(
                "INSERT INTO portal_flows VALUES(%s,%s,%s,%s,%s,%s,now()+interval '10 min')",
                (digest(token), host, state, nonce, verifier, target),
            )
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        query = urlencode(
            dict(
                client_id="portal",
                redirect_uri=callback,
                response_type="code",
                scope="openid profile email",
                nonce=nonce,
                state=state,
                code_challenge=challenge,
                code_challenge_method="S256",
            )
        )
        return redirect(
            handler, idp + "/application/o/authorize/?" + query, FLOW, token, 600
        )
    if path.path != "/oidc/callback" or any(
        len(params.get(k, [])) != 1 for k in ("code", "state")
    ):
        raise PermissionError
    key = read_cookie(handler.headers.get("Cookie", ""), FLOW)
    with storage.connect() as db:
        row = db.execute(
            "DELETE FROM portal_flows WHERE digest=%s AND host=%s AND state=%s AND expires>now() RETURNING nonce,verifier,destination",
            (key, host, params["state"][0]),
        ).fetchone()
    if not row:
        raise PermissionError
    nonce, verifier, target = row
    result = requests.post(
        backend + "/application/o/token/",
        data=dict(
            grant_type="authorization_code",
            code=params["code"][0],
            redirect_uri=callback,
            code_verifier=verifier,
            client_id="portal",
            client_secret=credential("portal"),
        ),
        allow_redirects=False,
        timeout=8,
    )
    if result.status_code != 200:
        raise PermissionError
    raw = result.json()["id_token"]
    issuer = backend + "/application/o/portal/"
    claims = jwt.decode(
        raw,
        jwks(issuer).get_signing_key_from_jwt(raw).key,
        algorithms=["RS256"],
        issuer=issuer,
        audience="portal",
        options={"require": ["exp", "iat", "sub", "nonce", "cube_session"]},
    )
    if not hmac.compare_digest(claims["nonce"], nonce):
        raise PermissionError
    with storage.connect() as db:
        db.execute(
            "INSERT INTO portal_sessions VALUES(%s,%s,%s,%s,now()+interval '8 hours')",
            (digest(token), host, UUID(claims["sub"]), UUID(claims["cube_session"])),
        )
    redirect(handler, target, SESSION, token, 28800)


def session_channel():
    return http.client.HTTPSConnection(
        os.getenv("CUBE_SESSION_HOST", "192.0.2.229"), timeout=8
    )


def actor(cookie, host, get):
    key = read_cookie(cookie, SESSION)
    with storage.connect() as db:
        row = db.execute(
            "SELECT subject::text,sid::text FROM portal_sessions WHERE digest=%s AND host=%s AND expires>now()",
            (key, host),
        ).fetchone()
    if not row:
        raise PermissionError
    sub, sid = row
    with closing(session_channel()) as conn:
        conn.request(
            "POST",
            "/portal-slo/check",
            headers={
                "Authorization": "Bearer " + credential("slo-console"),
                "X-Cube-Subject": sub,
                "X-Cube-Session": sid,
            },
        )
        code = conn.getresponse().status
    if code in (401, 403):
        with storage.connect() as db:
            db.execute("DELETE FROM portal_sessions WHERE digest=%s", (key,))
        raise PermissionError
    if code != 204:
        raise RuntimeError
    users = get("users/?uuid=" + sub)["results"]
    if len(users) != 1 or users[0]["uuid"] != sub:
        raise PermissionError
    return users[0], sid
