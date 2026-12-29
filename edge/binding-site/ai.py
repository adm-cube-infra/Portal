"""Site-local SQL adapter for the Cube AI single-server profile (no auth cache)."""
import os
import secrets
from pathlib import Path
import time
import sqlalchemy as sa
from service import select


def database_url():
    # Explicit selection: a missing or invalid secret never falls back to SQLite.
    path = os.environ.get("CUBE_AI_SQL_URL_FILE")
    if path is None:
        return "sqlite:///file:/data/one-api.db?mode=rw&uri=true"
    url = sa.engine.make_url(Path(path).read_text().strip())
    if url.drivername != "mysql+pymysql" or not all((url.host, url.username, url.password, url.database)):
        raise ValueError("invalid Cube AI MySQL connection")
    return url


class Adapter:
    def __init__(self, instance, url=None):
        self.instance = instance
        self.engine = sa.create_engine(url or database_url(), hide_parameters=True, pool_pre_ping=True)
        metadata = sa.MetaData()
        self.receipts = sa.Table("cube_binding_receipt", metadata,
                                 sa.Column("tx", sa.String(32), primary_key=True),
                                 sa.Column("applied", sa.Boolean, nullable=False))
        with self.engine.begin() as db:
            self.verify_instance(db)
            self.receipts.create(db, checkfirst=True)
        for name in ("users", "tokens", "user_sessions", "user_access_tokens",
                     "passkey_credentials", "user_oauth_bindings"):
            setattr(self, name, sa.Table(name, metadata, autoload_with=self.engine))

    def verify_instance(self, db):
        row = db.execute(sa.text("SELECT slot, instance_uuid, proof FROM cube_instance")).one()
        if row.slot != 1:
            raise ValueError("invalid database marker")
        self.instance.verify(row.instance_uuid, row.proof)

    def lookup(self, uid):
        u = self.users.c
        with self.engine.connect() as db:
            self.verify_instance(db)
            return db.scalar(sa.select(u.username).where(u.deleted_at.is_(None), u.oidc_id == uid))

    def probe(self):
        with self.engine.connect() as db:
            self.verify_instance(db)
            db.execute(sa.select(self.users.c.id).limit(1))

    def handle(self, d):
        with self.engine.begin() as db:
            preview = d["op"] == "list" or d["op"] != "status" and d["preview"]
            if not preview and db.dialect.name == "sqlite":
                db.exec_driver_sql("BEGIN IMMEDIATE")
            self.verify_instance(db)
            if preview:
                return self.operation(db, d)
            # A missing receipt on recovery is sealed as aborted. A racing late
            # write must win the same unique insert or roll back all mutations.
            tx = d["transaction"]
            table = self.receipts
            old = db.scalar(sa.select(table.c.applied).where(table.c.tx == tx))
            if old is not None:
                return dict(ok=old, settled=True)
            db.execute(table.insert().values(tx=tx, applied=False))
            result = dict(ok=False) if d["op"] == "status" else self.operation(db, d)
            if result.get("ok"):
                db.execute(table.update().where(table.c.tx == tx).values(applied=True))
            return dict(result, settled=True)

    def operation(self, db, d):
        users, sessions, tokens, access = self.users, self.user_sessions, self.tokens, self.user_access_tokens
        cols = users.c
        rows = []
        query = sa.select(cols.id, cols.username, cols.oidc_id, cols.role, cols.status,
                          cols.auth_version).where(cols.deleted_at.is_(None), cols.id > 1)
        for column in (cols.github_id, cols.discord_id, cols.wechat_id, cols.telegram_id, cols.linux_do_id):
            query = query.where(sa.func.coalesce(column, "") == "")
        for table in (self.passkey_credentials, self.user_oauth_bindings):
            other = sa.select(table.c.user_id).where(table.c.user_id == cols.id)
            if table is self.passkey_credentials:
                other = other.where(table.c.deleted_at.is_(None))
            query = query.where(~other.exists())
        if d["op"] != "list":
            query = query.with_for_update()
        for k, name, sub, role, status, v in db.execute(query.order_by(cols.id)):
            frozen = (sub or "").startswith("!cube:")
            if (sub and not frozen and sub != d["uid"]) or role != 1 or status != 1:
                continue
            rows.append(dict(id=str(k), label=name, version=str(v),
                             state="frozen" if frozen else "bound" if sub else "free"))
        if d["op"] == "list":
            return dict(rows=rows)
        row = select(d, rows)
        if not row:
            return dict(error="账号已变化")
        k = int(row["id"])
        if d["op"] == "bind" and db.scalar(sa.select(cols.id).where(cols.oidc_id == d["uid"]).limit(1)):
            return dict(error="该身份已关联")
        active = (sessions.c.user_id == k) & (sessions.c.status == "active")
        counts = [db.scalar(sa.select(sa.func.count()).select_from(table).where(where))
                  for table, where in ((sessions, active), (tokens, (tokens.c.user_id == k) & tokens.c.deleted_at.is_(None)),
                                       (access, access.c.user_id == k))]
        plan = [f"用户 ID {k} · 保留余额和历史用量",
                f"撤销 {counts[0]} 个会话、{counts[1]} 个模型 Key 和 {counts[2]} 个个人令牌",
                "清除旧密码及旧管理令牌，关联期间由 IAM 授权"]
        if d["preview"]:
            return dict(plan=plan)
        if plan != d["plan"]:
            return dict(error="令牌或会话已变化，请重新预览")
        oidc = {"bind": d["uid"], "freeze": "!cube:" + secrets.token_hex(16), "restore": ""}[d["op"]]
        changed = db.execute(users.update().where(cols.id == k, cols.auth_version == int(row["version"])).values(
            oidc_id=oidc, password=d["hash"] if d["op"] == "restore" else "",
            auth_version=cols.auth_version + 1, access_token=None, access_token_created_at=0))
        if changed.rowcount != 1:
            raise ValueError("stale user")
        db.execute(sessions.update().where(active).values(
            status="revoked", revoked_at=int(time.time()), revoked_reason="identity_change"))
        db.execute(access.delete().where(access.c.user_id == k))
        db.execute(tokens.update().where(tokens.c.user_id == k, tokens.c.deleted_at.is_(None)).values(status=2, expired_time=1,
                   deleted_at=sa.func.current_timestamp()))
        return dict(ok=True, login=row["label"])
