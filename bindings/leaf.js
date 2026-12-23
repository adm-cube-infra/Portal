const d = JSON.parse(require("fs").readFileSync(0, "utf8"));
function operation(store) {
  const users = store.users;

  const rows = [];
  const people = users
    .find(
      {},
      {
        email: 1,
        thirdPartyIdentifiers: 1,
        CUBE_FROZEN: 1,
        suspended: 1,
        isAdmin: 1,
        loginEpoch: 1,
      },
    )
    .sort({ _id: 1 })
    .toArray();
  for (const u of people) {
    const links = (u.thirdPartyIdentifiers || []).filter(
      (x) => x.providerId === "oidc",
    );
    if (links.length > 1 || (links.length && links[0].externalUserId !== d.uid))
      continue;
    if (!links.length && (u.isAdmin || u.suspended)) continue;
    rows.push({
      id: u._id.toString(),
      label: u.email,
      version: String(u.loginEpoch || 0),
      state: links.length ? "bound" : u.CUBE_FROZEN ? "frozen" : "free",
    });
  }
  if (d.op === "list") return { rows };
  const row = rows.find((x) => x.id === d.id);
  if (
    !row ||
    row.label !== d.expected.label ||
    row.state !== d.expected.state ||
    row.version !== d.expected.version ||
    (d.op === "bind" && rows.some((r) => r.state === "bound"))
  )
    return { error: "关联已变化" };
  const u = people.find((x) => x._id.toString() === row.id);
  const links = (u.thirdPartyIdentifiers || []).filter(
    (x) => x.providerId !== "oidc",
  );
  if (d.op === "bind")
    links.push({
      providerId: "oidc",
      externalUserId: d.uid,
      externalData: null,
    });
  const match = { user_id: { $in: [u._id, d.id] } };
  const count = store.oauthAccessTokens.countDocuments(match);
  const plan = [
    "保留原用户 ID、邮箱、项目及协作关系。",
    "清理网页会话，全部旧令牌过期，共 " + count + " 条令牌记录。",
    "清除本地管理员标记，关联期间按 IAM 授权。",
  ];
  if (d.preview) return { plan };
  if (JSON.stringify(plan) !== JSON.stringify(d.plan))
    return { error: "令牌记录已变化，请重新预览" };
  const result = users.updateOne(
    { _id: u._id, loginEpoch: u.loginEpoch ?? null },
    {
      $inc: { loginEpoch: 1 },
      $set: {
        thirdPartyIdentifiers: links,
        hashedPassword: d.hash,
        isAdmin: false,
        CUBE_FROZEN: d.op === "freeze",
        CUBE_SUSPENDED: false,
        CUBE_ADMIN: false,
        CUBE_CLEANUP_PENDING: false,
      },
    },
  );
  if (result.modifiedCount !== 1) throw Error("stale account");
  store.oauthAccessTokens.updateMany(match, {
    $set: {
      accessTokenExpiresAt: new Date(0),
      refreshTokenExpiresAt: new Date(0),
      expiresAt: new Date(0),
    },
  });
  store.CUBE_SESSION_CLEANUP.updateOne(
    { _id: d.id },
    { $set: { at: new Date() } },
    { upsert: true },
  );
  return { ok: true, login: u.email };
}
if (d.op === "list") print(JSON.stringify(operation(db)));
else {
  const session = db.getMongo().startSession();
  try {
    session.startTransaction({
      readConcern: { level: "snapshot" },
      writeConcern: { w: "majority" },
    });
    const result = operation(session.getDatabase(db.getName()));
    if (result.ok) session.commitTransaction();
    else session.abortTransaction();
    print(JSON.stringify(result));
  } catch (e) {
    try {
      session.abortTransaction();
    } catch {}
    throw e;
  } finally {
    session.endSession();
  }
}
