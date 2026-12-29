"""Reconcile portal-owned lab tunnels. Retain IDs across retries, expose DNS last."""

from pathlib import Path
import os, json, re, requests
from psycopg.types.json import Jsonb


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def reconcile(db, r):
    node = r["id"]
    check(re.fullmatch("c[1-9][0-9]{0,2}", node), "node")
    cfg = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "cloud").read_text())
    host = r["app"].get("externalDns", f"{r['app']['dns']}-test.external.example.org")
    check(host and host.endswith(".external.example.org"), "external DNS")
    name = f"cube-{node}-test"
    claim = "ssh_external_" + node
    resources = r["resources"]
    enabled = r["wan"]
    provider = cfg["idp"]
    dns = "zones/" + cfg["zone"] + "/dns_records"

    def call(path, method="GET", body=None, missing=False):
        prefix = "" if path.startswith("zones/") else "accounts/" + cfg["account"] + "/"
        result = requests.request(
            method,
            "https://api.cloudflare.com/client/v4/" + prefix + path,
            json=body,
            headers={"Authorization": "Bearer " + cfg["token"]},
            timeout=12,
            allow_redirects=False,
        )
        if missing and result.status_code == 404:
            return None
        if not result.ok or not result.json().get("success"):
            print("CF", method, path.split("/")[0], result.status_code, flush=True)
            raise RuntimeError("Cloudflare")
        return result.json()["result"]

    def save(detail):
        db.execute(
            "UPDATE enrolled SET resources=%s,detail=%s WHERE id=%s",
            (Jsonb(resources), detail, node),
        )
        return False

    if not enabled and not resources:
        return True
    tid = resources.get("tunnel")
    aid = resources.get("app")
    did = resources.get("dns")
    if not resources:
        check(call("zones/" + cfg["zone"])["name"] == "external.example.org", "zone")
        check(not call(dns + "?name=" + host), "dns")
        check(not call("cfd_tunnel?is_deleted=false&name=" + name), "tunnel")
        for app in call("access/apps?per_page=100"):
            for entry in [
                app.get("domain") or "",
                *[x.get("uri", "") for x in app.get("destinations", [])],
            ]:
                check(entry.split("/")[0] not in (host, "*.external.example.org"), "access")
        resources["host"] = host
        return save("已核对域名与资源归属")
    check(resources["host"] == host, "ownership")
    if not enabled:
        if did:
            obj = call(dns + "/" + did, missing=True)
            if obj:
                check(
                    obj["name"] == host and obj["content"] == tid + ".cfargotunnel.com",
                    "dns",
                )
                call(dns + "/" + did, "DELETE")
            del resources["dns"]
            return save("已撤下 DNS")
        if tid:
            path = "cfd_tunnel/" + tid
            tunnel = call(path, missing=True)
            if tunnel and not tunnel.get("deleted_at"):
                check(tunnel["name"] == name, "tunnel")
                if not resources.get("stopping"):
                    call(
                        path + "/configurations",
                        "PUT",
                        {"config": {"ingress": [{"service": "http_status:404"}]}},
                    )
                    resources["stopping"] = True
                    db.execute(
                        "UPDATE enrolled SET connector=NULL WHERE id=%s", (node,)
                    )
                    return save("等待节点关闭连接器")
                if tunnel["status"] in ("healthy", "degraded"):
                    return False
                call(path, "DELETE")
            del resources["tunnel"]
            return save("已解除 Tunnel")
        if aid:
            obj = call("access/apps/" + aid, missing=True)
            if obj:
                check(
                    obj["domain"] == host
                    and obj["name"] == "Cube SSH " + node.upper() + " Test",
                    "access",
                )
                call("access/apps/" + aid, "DELETE")
            del resources["app"]
            return save("已解除 Access")
    if resources.get("claim", False) != enabled:
        path = "access/identity_providers/" + provider
        idp = call(path)
        c = idp["config"]
        check(
            idp["type"] == "oidc"
            and idp["name"] == "Cube ID Test"
            and c["client_id"] == "cloudflare-access-test"
            and c["auth_url"] == "https://id-test.external.example.org/application/o/authorize/"
            and c["pkce_enabled"],
            "idp",
        )
        claims = c["claims"]
        if (claim in claims) != enabled:
            fields = {
                k: c[k]
                for k in (
                    "client_id",
                    "auth_url",
                    "token_url",
                    "certs_url",
                    "pkce_enabled",
                    "scopes",
                )
            }
            fields.update(
                client_secret=cfg["secret"],
                claims=claims + [claim]
                if enabled
                else [x for x in claims if x != claim],
            )
            call(path, "PUT", dict(type="oidc", name=idp["name"], config=fields))
            check(
                set(call(path)["config"]["claims"]) == set(fields["claims"]), "claims"
            )
        resources["claim"] = enabled
        return save("已同步节点登录声明")
    if not enabled:
        resources.clear()
        save("已移除外网资源")
        return True
    rule = dict(
        oidc=dict(claim_name=claim, claim_value="allow", identity_provider_id=provider)
    )
    if not aid:
        policy = dict(
            name="Cube Test " + claim, decision="allow", include=[rule], precedence=1
        )
        data = dict(
            name="Cube SSH " + node.upper() + " Test",
            type="self_hosted",
            domain=host,
            destinations=[dict(type="public", uri=host)],
            allowed_idps=[provider],
            auto_redirect_to_identity=True,
            app_launcher_visible=False,
            session_duration="15m",
            policies=[policy],
        )
        resources["app"] = call("access/apps", "POST", data)["id"]
        return save("已创建 Access 应用")
    app = call("access/apps/" + aid)
    (pol,) = app["policies"]
    check(
        app["domain"] == host
        and app["allowed_idps"] == [provider]
        and pol["decision"] == "allow"
        and pol["include"] == [rule],
        "policy",
    )
    if not tid:
        resources["tunnel"] = call(
            "cfd_tunnel", "POST", dict(name=name, config_src="cloudflare")
        )["id"]
        return save("已创建独立 Tunnel")
    path = "cfd_tunnel/" + tid
    tunnel = call(path)
    check(tunnel["name"] == name, "tunnel")
    routes = [
        dict(hostname=host, service="ssh://127.0.0.1:2222"),
        dict(service="http_status:404"),
    ]
    if not r["connector"]:
        call(path + "/configurations", "PUT", dict(config=dict(ingress=routes)))
        db.execute(
            "UPDATE enrolled SET connector=%s WHERE id=%s",
            (call(path + "/token"), node),
        )
        return save("等待节点连接")
    if tunnel["status"] != "healthy":
        return False
    check(call(path + "/configurations")["config"]["ingress"] == routes, "route")
    target = tid + ".cfargotunnel.com"
    if not did:
        check(not call(dns + "?name=" + host), "dns")
        resources["dns"] = call(
            dns,
            "POST",
            dict(type="CNAME", name=host, content=target, proxied=True, ttl=1),
        )["id"]
        return save("验证外网 DNS")
    record = call(dns + "/" + did)
    check(
        record["name"] == host and record["content"] == target and record["proxied"],
        "DNS",
    )
    return True
