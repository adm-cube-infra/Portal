"""Read-only service probes. No interactive user's credentials are needed."""

import http.client, json, os, secrets, ssl, subprocess, time
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import engine, modules
from web_trust import receipt

LDAP_PORT = 636
LDAP_BASE = "dc=cube,dc=test"
LDAP_READER = "CUBE_LDAP_READER"
PORTAL_CLIENT = "portal"
PORTAL_SLUG = "portal"


def require(ok):
    if not ok:
        raise RuntimeError("service check failed")


def get(url, headers=None):
    dest = urlsplit(url)
    require(dest.scheme == "https" and dest.hostname and not dest.username)
    conn = http.client.HTTPSConnection(dest.hostname, dest.port, timeout=5)
    try:
        conn.request("GET", dest.path, headers=headers or {})
        response = conn.getresponse()
        return (
            response.status,
            response.getheader("Location", ""),
            response.read(524288),
        )
    finally:
        conn.close()


def host(prefix):
    return (
        prefix
        + os.environ["CUBE_HOST_SUFFIX"]
        + "."
        + os.environ["CUBE_INTERNAL_DOMAIN"]
    )


def directory():
    reader = json.loads(
        (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "reader").read_text()
    )
    code, _, body = get(
        "https://" + engine.NODES["m"] + "/api/v3/core/users/me/",
        {"Authorization": "Bearer " + reader["token"]},
    )
    require(code == 200 and json.loads(body)["user"]["is_active"])
    result = subprocess.run(
        [
            "ldapsearch",
            "-LLL",
            "-x",
            "-H",
            f"ldaps://{host('id')}:{LDAP_PORT}",
            "-D",
            f"cn={LDAP_READER},ou=users,{LDAP_BASE}",
            "-y",
            "/root/lab/reader.secret",
            "-b",
            LDAP_BASE,
            f"(cn={LDAP_READER})",
            "cn",
        ],
        capture_output=True,
        timeout=8,
        check=True,
        env=dict(
            os.environ,
            LDAPTLS_REQCERT="demand",
            LDAPTLS_CACERT="/usr/local/share/ca-certificates/cube.crt",
        ),
    )
    require(f"cn: {LDAP_READER}".encode() in result.stdout.splitlines())


def redirect(url, client, callback):
    code, loc, _ = get(url)
    u = urlsplit(loc)
    args = parse_qs(u.query)
    require(
        code in (302, 303, 307)
        and u.scheme == "https"
        and u.netloc == host("id")
        and u.path == "/application/o/authorize/"
        and args.get("client_id") == [client]
        and args.get("redirect_uri") == [callback]
        and args.get("state")
    )


def discovery(slug):
    issuer = f"https://{host('id')}/application/o/{slug}/"
    code, _, b = get(issuer + ".well-known/openid-configuration")
    cfg = json.loads(b)
    require(
        code == 200 and cfg["issuer"] == issuer and cfg["jwks_uri"] == issuer + "jwks/"
    )
    code, _, b = get(cfg["jwks_uri"])
    require(code == 200 and any(k.get("use") == "sig" for k in json.loads(b)["keys"]))


def portal():
    discovery(PORTAL_SLUG)
    origin = "https://" + host("portal")
    redirect(origin + "/oidc/login", PORTAL_CLIENT, origin + "/oidc/callback")


def web(a):
    origin, kind = a["origin"], a["kind"]
    modules.preflight(a)
    discovery(a["id"])
    if kind == "ai":
        code, _, b = get(origin + "/api/status")
        d = json.loads(b)
        require(
            code == 200
            and d["success"]
            and d["data"]["oidc_enabled"]
            and d["data"]["oidc_client_id"] == a["id"]
            and d["data"]["oidc_authorization_endpoint"]
            == "https://" + host("id") + "/application/o/authorize/"
        )
    else:
        code, _, b = get(origin + ("/status" if kind == "overleaf" else "/"))
        require(
            code == 200
            and (b"web is alive" in b if kind == "overleaf" else b"/auth/cube" in b)
        )
        redirect(
            origin + ("/oidc/login" if kind == "overleaf" else "/auth/cube"),
            a["id"],
            a["callback"],
        )


def database():
    cmd = """IFS= read -r MYSQL_PWD || test -n "$MYSQL_PWD"
    export MYSQL_PWD
    exec mysql --ssl-mode=VERIFY_CA --ssl-ca=/var/lib/mysql/ca.pem --ssl-cert=/var/lib/mysql/client-cert.pem --ssl-key=/var/lib/mysql/client-key.pem -h127.0.0.1 -uadm_report -N -e "SELECT COUNT(*) FROM accounting.cluster_node; SHOW SESSION STATUS LIKE 'Ssl_cipher';" """
    with open("/root/lab/unified/secrets/report", "rb") as f:
        result = subprocess.run(
            ["docker", "exec", "-i", "usage-db-1", "sh", "-ec", cmd],
            stdin=f,
            capture_output=True,
            timeout=10,
            check=True,
        )
    lines = result.stdout.splitlines()
    require(
        lines[0].isdigit()
        and lines[1].startswith(b"Ssl_cipher\t")
        and lines[1].split()[1]
    )


def signing(pair, oidc):
    import jwt
    from pki import unpack

    cert, key = unpack(pair)
    claims = dict(
        aud="urn:cube:certificate-self-test",
        jti=secrets.token_hex(24),
        exp=int(time.time()) + 30,
    )
    token = jwt.encode(claims, key, algorithm="RS256")
    public = cert.public_key()
    if oidc:
        code, _, b = get(
            "https://" + host("id") + "/application/o/" + PORTAL_SLUG + "/jwks/"
        )
        require(code == 200)
        jwk = next(k for k in json.loads(b)["keys"] if k.get("use") == "sig")
        public = jwt.PyJWK.from_dict(jwk).key
    require(
        jwt.decode(token, public, algorithms=["RS256"], audience=claims["aud"])
        == claims
    )


def sites():
    return [
        a
        for a in engine.BY_ID.values()
        if a.get("receiver") and a.get("phase") == "active"
    ]


def check(seq, values, tag):
    def probe(site, label, fn):
        deadline = time.monotonic() + 65
        while True:
            try:
                fn()
            except Exception as exc:
                if time.monotonic() < deadline:
                    time.sleep(2)
                    continue
                receipt(seq, site, tag + " " + label, "失败 " + type(exc).__name__)
                raise
            receipt(seq, site, tag + " " + label, "通过")
            return

    sql = "mysql-ca" in values
    if sql:
        probe("Usage", "MySQL TLS 登录与数据查询", database)
    else:
        probe("SSO", "目录 API 与 LDAPS 绑定查询", directory)
        if "jwt" in values or "oidc" in values:
            probe(
                "SSO",
                "签名验签",
                lambda: signing(values.get("oidc") or values["jwt"], "oidc" in values),
            )
        probe("Portal", "OIDC 发现与授权跳转", portal)
    for a in sites():
        if not sql or a["kind"] == "usage":
            probe(a["id"], "实例鉴权、业务与 OIDC", lambda: web(a))
