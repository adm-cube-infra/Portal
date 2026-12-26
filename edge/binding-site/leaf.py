"""Site-local Overleaf adapter. MongoDB must support transactions."""
from datetime import datetime, timezone
import os

from bson import ObjectId
from pymongo import MongoClient
from pymongo.read_concern import ReadConcern
from pymongo.write_concern import WriteConcern
from redis import Redis
from service import select


class Adapter:
    def __init__(self, instance, uri="mongodb://mongo/sharelatex?replicaSet=overleaf", host="redis"):
        self.instance = instance
        self.db = MongoClient(os.environ.get("OVERLEAF_MONGO_URL", uri), serverSelectionTimeoutMS=3000).get_default_database()
        self.verify_instance()
        self.cache = Redis(host=host, password=os.environ.get("OVERLEAF_REDIS_PASS"), socket_timeout=3, socket_connect_timeout=3)

    def verify_instance(self, session=None):
        row = self.db.CUBE_INSTANCE.find_one({"_id": "site"}, session=session)
        if not row:
            raise ValueError("missing database marker")
        self.instance.verify(row.get("CUBE_UUID"), row.get("CUBE_PROOF"))

    def lookup(self, uid):
        self.verify_instance()
        user = self.db.users.find_one({"thirdPartyIdentifiers": {"$elemMatch": {
            "providerId": "oidc", "externalUserId": uid}}}, {"email": 1})
        return user and user.get("email")

    def probe(self):
        self.verify_instance()
        if not self.db.client.admin.command("hello").get("setName") or not self.cache.ping():
            raise RuntimeError("replica set and Redis required")

    def handle(self, d):
        if d["op"] == "list" or d["op"] != "status" and d["preview"]:
            self.verify_instance()
            return self.operation(d, None)
        tx = d["transaction"]
        with self.db.client.start_session() as session:
            with session.start_transaction(read_concern=ReadConcern("snapshot"),
                                           write_concern=WriteConcern("majority")):
                self.verify_instance(session)
                receipt = self.db.CUBE_BINDING_RECEIPTS.find_one({"_id": tx}, session=session)
                if receipt is None:
                    result = dict(ok=False) if d["op"] == "status" else self.operation(d, session)
                    receipt = dict(_id=tx, **result)
                    self.db.CUBE_BINDING_RECEIPTS.insert_one(receipt, session=session)
        if receipt.get("ok") and "sessions" in receipt:
            # Only remove the keys that existed before the change. The pending
            # receipt also survives a crash between Mongo commit and Redis.
            group = "UserSessions:{" + receipt["id"] + "}"
            keys = receipt["sessions"]
            if keys:
                with self.cache.pipeline() as pipe:
                    pipe.delete(*keys).srem(group, *keys).execute()
            self.db.CUBE_BINDING_RECEIPTS.update_one({"_id": tx}, {"$unset": {"sessions": ""}})
        return dict(settled=True, **{k: receipt[k] for k in ("ok", "login", "error") if k in receipt})

    def operation(self, d, session):
        db = self.db
        rows = []
        fields = ["email", "thirdPartyIdentifiers", "suspended", "isAdmin", "loginEpoch", "CUBE_FROZEN"]
        for u in db.users.find({}, fields, session=session).sort("_id"):
            links = u.get("thirdPartyIdentifiers") or []
            if links and (len(links) != 1 or links[0].get("providerId") != "oidc"
                          or links[0].get("externalUserId") != d["uid"]):
                continue
            if u.get("suspended") or not u.get("email"):
                continue
            rows.append(dict(localAdmin=bool(not links and not u.get("CUBE_FROZEN") and u.get("isAdmin")),
                             id=str(u["_id"]), label=u["email"], version=str(u.get("loginEpoch") or 0),
                             state="bound" if links else "frozen" if u.get("CUBE_FROZEN") else "free"))
        if d["op"] == "list":
            return dict(rows=rows)
        row = select(d, rows)
        if not row:
            return dict(error="账号已变化")
        key = row["id"]
        user = ObjectId(key)
        links = []
        if d["op"] == "bind":
            if db.users.find_one({"thirdPartyIdentifiers": {"$elemMatch": {
                    "providerId": "oidc", "externalUserId": d["uid"]}}}, {"_id": 1}, session=session):
                return dict(error="该身份已关联")
            links.append(dict(providerId="oidc", externalUserId=d["uid"], externalData=None))
        match = {"user_id": {"$in": [user, key]}}
        count = db.oauthAccessTokens.count_documents(match, session=session)
        keys = sorted(k for k in self.cache.smembers("UserSessions:{" + key + "}") if k.startswith(b"sess:"))
        plan = ["保留用户 ID、邮箱、项目和协作关系",
                f"清理 {len(keys)} 个会话，撤销 OAuth 和 Git 令牌，共 {count} 条记录",
                "清除原密码和重置链接，关联期间由 IAM 授权"]
        if row["localAdmin"] and d["op"] == "bind":
            plan.append("移除本地管理员身份，改由 Cube ID 管理此实例的管理员权限")
        elif d["op"] == "restore":
            plan.append("恢复为本地普通用户，不恢复管理员身份")
        if d["preview"]:
            return dict(plan=plan)
        if plan != d["plan"]:
            return dict(error="令牌或会话已变化，请重新预览")
        db.users.update_one({"_id": user}, {"$inc": {"loginEpoch": 1}, "$set": dict(
            thirdPartyIdentifiers=links, isAdmin=False, adminRoles=[],
            hashedPassword=d["hash"] if d["op"] == "restore" else "",
            CUBE_FROZEN=d["op"] == "freeze", CUBE_ADMIN=False, CUBE_SUSPENDED=False,
            CUBE_CLEANUP_PENDING=False)}, session=session)
        epoch = datetime.fromtimestamp(0, timezone.utc)
        db.oauthAccessTokens.update_many(match, {"$set": dict(
            accessTokenExpiresAt=epoch, refreshTokenExpiresAt=epoch, expiresAt=epoch)}, session=session)
        db.tokens.delete_many({"data.user_id": match["user_id"]}, session=session)
        return dict(ok=True, login=row["label"], id=key, sessions=keys)
