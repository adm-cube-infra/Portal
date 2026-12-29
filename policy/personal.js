"use strict";
const stamp = (us) =>
  new Date(us / 1000).toLocaleString("zh-CN", { hour12: false });
const nodeLabel = (n) =>
  state.nodeLabels?.[n] || state.apps?.find(a=>a.id===n)?.title || n;
function actionLabel(a) {
  return (
    {
      "add-key": "登记公钥",
      "revoke-key": "撤销公钥",
      "revoke-and-close": "撤销并断连",
      "close-session": "退出 SSH 会话",
      "close-node": "退出 SSH 并清理任务",
    }[a] || a
  );
}
function cred(r) {
  return r.auth === "password" ? "密码" : r.fp || "认证方式待核对";
}
function displayResult(r) {
  if (!r) return "等待节点回执";
  const [type, count] = r.split(":");
  return (
    {
      closed: "已断开 " + count + " 条",
      gone: "无匹配连接",
      unknown: "已断开 " + count + " 条，另有来源不明的连接",
      failed: "执行失败",
    }[type] || "待核对"
  );
}
let profileSeq = 0;
async function loadProfile(subject, notice = "") {
  const serial = ++profileSeq,
    own = !subject,
    dest = $(own ? "#profile" : "#key-admin");
  if (!own) dest.hidden = false;
  const payload = own ? {} : { subject };
  const current = () => serial === profileSeq && (own || subject === id);
  if (!own || !dest.children.length)
    dest.textContent = "正在核对身份和节点连接…";
  try {
    const d = await request("profile", payload);
    if (!current()) return;
    const hosts = entries(d.hosts),
      list = entries(d.info).flatMap(([n, v]) =>
        v.sessions.map((x) => ({ ...x, n, online: v.online })),
      );
    const config = hosts
      .map(
        ([n, h]) =>
          (d.lan?.[n]?.ip === h ? "# " + d.lan[n].name + " / " + h + "\n" : "") +
          "Host cube-" +
          n +
          "\n    HostName " +
          sshHost(d.lan?.[n], h) +
          "\n    User " +
          d.username +
          (SSH_PORT === 22 ? "" : "\n    Port " + SSH_PORT) +
          (d.external?.[n]
            ? "\n\nHost cube-" +
              n +
              "-external\n    HostName " +
              d.external[n] +
              "\n    User " +
              d.username +
              "\n    ProxyCommand cloudflared access ssh --hostname %h"
            : ""),
      )
      .join("\n\n");
    const title = (s) => "<h2>" + esc(s) + "</h2>",
      detail = (s, x) =>
        "<details><summary>" + esc(s) + "</summary>" + x + "</details>";
    const rec = (a, b) =>
      '<div class="record"><strong>' +
      esc(a) +
      "</strong><span>" +
      esc(b) +
      "</span></div>";
    const sessionTitle = (r) =>
      nodeLabel(r.n || r.node) +
      (r.external ? " · 外网入口 · " : " · 内网入口 · ") +
      r.ip +
      " · " +
      stamp(r.at);
    const block = (head, body) => {
      const key = {
        账户与安全: "account",
        我的生效权限与策略: "permissions",
        关联账号与用量: "linked",
        "SSH 连接": "connect",
        "SSH 公钥": "keys",
        操作记录: "history",
      }[head];
      return (
        '<section data-page="' + key + '">' + title(head) + body + "</section>"
      );
    };
    let html =
      '<div class="bar"><strong>' +
      esc(own ? (state.iam ? "个人中心" : state.personal[0]?.title || "节点") : d.username + " · 凭据管理") +
      '</strong><button data-refresh>刷新状态</button></div><p class="ok" role="status">' +
      esc(notice) +
      "</p>";
    if (own) {
      html += block(
        "账户与安全",
        (state.iam ? identityControls() : "") + "<p>Cube ID　" +
          esc(d.subject) +
          '</p><a href="/if/user/settings">Cube ID 账号设置</a> · <a href="/if/flow/default-password-change/?next=%2Fif%2Fuser%2Fsettings">修改密码</a>' +
          (state.manager ? ' · <a href="/admin/">管理授权</a>' : "") +
          detail(
            "最近的 Cube ID 登录",
            d.events
              ?.map(([at, ip]) => rec(stamp(at * 1e6), ip || "未记录"))
              .join("") || "暂无可用记录",
          ),
      );
      html += block(
        "我的生效权限与策略",
        d.rights
          .map((x) =>
            rec(x.title, (x.value ? "已启用" : "已关闭") + " · " + x.source),
          )
          .join(""),
      );
      let accounts = "";
      for (const app of d.linkedApps || [])
        accounts += '<div id="linked-' + esc(app.id) + '">正在核对关联身份…</div>';
      for (const ledger of d.ledgers || [])
        accounts += '<div id="usage-mini-' + esc(ledger.id) + '">正在加载本人用量…</div>';
      if (accounts) html += block("关联账号与用量", accounts);
      if (hosts.length)
        html += block(
          "SSH 连接",
          hosts
            .map(
              ([n, h]) =>
                rec(
                  nodeLabel(n),
                  d.username + (n === "m" ? (d.external?.[n] ? " · 不采集会话" : " · 仅内网 · 不采集会话") :
                    " · UID " + (d.info[n]?.uid ?? "未报告") +
                    (d.info[n]?.online ? " · 节点回执在线" : " · 节点回执过期")),
                ) +
                connectionLines(d.lan?.[n], h, d.external?.[n], d.externalStatus?.[n]) +
                '<div class="record"><code>' +
                esc(sshCommand(d.username, d.lan?.[n], h)) +
                "</code><button data-copy>复制内网命令</button></div>" +
                (d.external?.[n] ? '<div class="record"><code>' +
                esc("ssh -o 'ProxyCommand=cloudflared access ssh --hostname %h' " + d.username + "@" + d.external[n]) +
                "</code><button data-copy>复制外网命令</button></div>" : ""),
            )
            .join("") +
            detail(
              "SSH 配置 · VS Code Remote SSH",
              "<p>添加到 ~/.ssh/config</p>" +
                (Object.keys(d.external || {}).length
                  ? "<p>外网连接需安装 cloudflared。</p>"
                  : "") +
                "<pre>" +
                esc(config) +
                "</pre><button data-config>复制配置</button>",
            ),
        );
    }
    if (d.keys) {
      html += block(
        "SSH 公钥",
        
          d.keys
            .map(
              (k, i) =>
                '<article><div class="bar"><strong>' +
                esc(k.label) +
                '</strong><button data-revoke="' +
                i +
                '">撤销</button></div><p>' +
                esc(k.body.split(" ")[0]) +
                " · " +
                stamp(k.created) +
                "</p><code>" +
                esc(k.fp) +
                "</code>" +
                detail("查看公钥", "<code>" + esc(k.body) + "</code>") +
                "</article>",
            )
            .join("") +
          (own
            ? '<div class="new-key"><label>设备备注<input id="key-label" placeholder="例如 实验室工作站" maxlength="80"></label><label>OpenSSH 公钥<textarea id="key-text" rows="3" placeholder="ssh-ed25519 …"></textarea></label><p>粘贴 .pub 文件中的单行公钥。</p><button data-add>添加公钥</button></div>'
            : ""),
      );
      if (own && hosts.some(([n]) => n !== "m")) {
        html +=
          '<div id="ssh-mine" data-page="ssh"></div>' +
          detail(
            "最近观测到的 SSH 连接",
            d.history.map((r) => rec(sessionTitle(r), cred(r))).join("") ||
              "暂无记录",
          );
      }
      html += block(
        "操作记录",
        d.results.length
          ? detail(
              "断连回执",
              d.results
                .map((r) =>
                  rec(
                    nodeLabel(r.node) + " · " + stamp(r.at),
                    displayResult(r.result) + " · " + r.item,
                  ),
                )
                .join(""),
            )
          : "",
      );
      html += detail(
        "公钥与连接审计",
        d.audit
          .map((r) =>
            rec(
              actionLabel(r.action) + " · " + r.actor + " · " + stamp(r.at),
              r.item,
            ),
          )
          .join("") || "暂无变更",
      );
    }
    dest.innerHTML = html;
    if (own) {
      for (const item of dest.querySelectorAll(":scope > details"))
        item.dataset.page = item.previousElementSibling.dataset.page;
      if (state.iam) setupIdentity();
      personalNav();
      showPersonal();

    }
    const status = dest.querySelector('[role="status"]');
    const perform = async (route, data) => {
      dest.inert = true;
      try {
        await request(route, { ...payload, ...data });
        if (current())
          await loadProfile(
            subject,
            data.close || route === "close-session"
              ? "请求已提交，请刷新查看各节点回执。"
              : "已保存",
          );
      } finally {
        dest.inert = false;
      }
    };
    dest.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn || !current()) return;
      const a = btn.dataset;
      try {
        if ("refresh" in a) return await loadProfile(subject);
        if ("copy" in a || "config" in a) {
          await navigator.clipboard.writeText(
            "copy" in a
              ? btn.previousElementSibling.textContent
              : config + "\n",
          );
          btn.textContent = "已复制";
          return;
        }
        if ("add" in a) {
          const key = $("#key-text").value.trim();
          if (/PRIVATE KEY|[\r\n]/.test(key))
            throw Error("只允许粘贴一行 .pub 公钥");
          await perform("add-key", { label: $("#key-label").value, key });
        }
        if ("revoke" in a) {
          const k = d.keys[a.revoke],
            dialog = document.createElement("dialog");
          dialog.innerHTML =
            title("撤销公钥 · " + k.label) +
            "<code>" +
            esc(k.fp) +
            "</code>" +
            (list
              .filter((r) => r.fp === k.fp)
              .map((r) => rec(sessionTitle(r), r.online ? "匹配" : "上次快照"))
              .join("") || "<p>当前快照未发现匹配连接。</p>") +
            '<label><input id="disconnect-key" type="checkbox" checked> 同时断开计算节点上使用此公钥建立的连接</label><p>对应的端口转发和提权进程也会中断。</p><button>取消</button> <button id="confirm-revoke">确认撤销</button>';
          document.body.append(dialog);
          dialog.onclose = () => dialog.remove();
          dialog.querySelector("button").onclick = () => dialog.close();
          dialog.querySelector("#confirm-revoke").onclick = async () => {
            const close = dialog.querySelector("input").checked;
            dialog.close();
            try {
              await perform("revoke-key", { id: k.id, close });
            } catch (e) {
              alert(e.message);
            }
          };
          dialog.showModal();
        }
      } catch (e) {
        alert(e.message);
      }
    };
    if (own) for (const app of d.linkedApps || []) {
      const row = document.getElementById("linked-" + app.id);
      if (row) request("linked-account", {instance: app.id})
        .then(r => row.innerHTML = rec(app.title, r.login || "尚未关联"))
        .catch(() => row.innerHTML = rec(app.title, "暂时无法核对"));
    }
    if (own) await Promise.all((d.ledgers || []).map(async ledger => {
      const mini = document.getElementById("usage-mini-" + ledger.id);
      if (!mini) return;
      try {
        const u = await request("usage", {instance: ledger.id});
        mini.innerHTML =
          rec(
            ledger.title,
            {
              ok: "已关联 · 近七天本人用量",
              no_nodes: "已登录台账，暂无可查看的计算节点",
              empty: "已关联计算节点，近七天暂无本人用量",
              disabled: "台账账户已停用",
              unlinked: "请先通过 Cube ID 登录台账",
            }[u.state],
          ) +
          (u.state === "ok"
            ? [
                ["cpu", "CPU 核时"],
                ["gpu", "GPU 卡时"],
                ["ram", "内存峰值 GiB"],
                ["login", "登录节点小时"],
              ]
                .map(([key, label]) => rec(label, u[key] ?? "N/A"))
                .join("")
            : "");
      } catch {
        mini.textContent = ledger.title + " 暂时不可用，请稍后刷新。";
      }
    }));
  } catch (e) {
    if (current()) {
      dest.textContent = e.message;
      if (own) $("#status").textContent = e.message;
    }
  }
}

async function loadWebSessions(
  notice = "",
  subject,
  area = $("#web-sessions"),
) {
  const payload = subject ? { subject } : {};
  if (subject) area.hidden = false;
  area.textContent = "正在读取 Cube ID 活动会话…";
  const time = (value) =>
    value ? new Date(value).toLocaleString("zh-CN", { hour12: false }) : "未知";
  try {
    const { sessions, username, own } = await request("web-sessions", payload);
    area.innerHTML =
      `<section><div class="bar"><h2>活动服务会话 · ${esc(username)}</h2>
      <button data-reload>刷新</button>
      <button data-end="others" ${!sessions.some((s) => !s.current) ? "disabled" : ""}>${own ? "退出其他所有会话" : "退出全部服务会话"}</button></div>
      <p>退出会话会同时退出该次登录关联的网页应用。</p>
      <p role="status">${esc(notice)}</p>` +
      (!sessions.length ? "<p>暂无活动服务会话</p>" : "") +
      sessions
        .map((s) => {
          const device =
            [s.device, s.os, s.browser]
              .filter((x) => x && x !== "Other")
              .join(" · ") || "未知设备";
          return `<div class="record"><div><strong>${esc(device)}</strong>
          <small>${esc(s.source ? s.source + "入口" + (s.ip ? " · " + s.ip : "") : "入口未记录")} · 最近活动 ${time(s.last)}</small>
          <small>到期时间 ${time(s.expires)}</small></div>
          ${s.current ? "<strong>当前会话</strong>" : '<button data-end="' + esc(s.id) + '">退出此会话</button>'}</div>`;
        })
        .join("") +
      "</section>";
    area.querySelector("[data-reload]").onclick = () =>
      loadWebSessions("", subject, area);
    area.querySelectorAll("[data-end]").forEach((button) => {
      button.onclick = async () => {
        const end = button.dataset.end;
        if (
          !confirm(
            username +
              " · " +
              (end === "others"
                ? own
                  ? "退出除当前会话外的所有服务会话？"
                  : "退出该用户的全部服务会话？"
                : "退出所选会话及其关联应用？"),
          )
        )
          return;
        area.querySelectorAll("button").forEach((b) => (b.disabled = true));
        try {
          const result = await request("web-sessions", { ...payload, end });
          await loadWebSessions(
            "已退出 " +
              result.closed +
              " 条会话。" +
              (result.failed ? result.failed + " 条失败，请重试。" : ""),
            subject,
            area,
          );
        } catch (error) {
          await loadWebSessions(error.message, subject, area);
        }
      };
    });
  } catch (error) {
    area.textContent = "无法读取活动会话。" + error.message;
  }
}

const sshReads = new WeakMap();
async function loadSSH(area, subject, notice = "", background = false) {
  const prior = sshReads.get(area);
  clearTimeout(prior?.timer);
  const read = {};
  sshReads.set(area, read);
  const current = () => area.isConnected && sshReads.get(area) === read && !area.inert;
  const visible = () => !document.hidden && !area.closest("[hidden]");
  const again = () => {
    if (!current()) return;
    read.timer = setTimeout(() => {
      if (!current()) return;
      if (visible()) loadSSH(area, subject, "", true);
      else if (subject) again();
    }, 5000);
  };
  const payload = subject ? { subject } : {};
  if (!background) area.textContent = "正在读取 SSH 会话…";
  try {
    const { username, nodes, info, results } = await request(
      "ssh-sessions",
      payload,
    );
    if (!current()) return;
    const signature = JSON.stringify([username, nodes, results,
      nodes.map(n => [info[n]?.online, info[n]?.sessions])]);
    if (background && signature === prior?.signature && area.querySelector("section")) {
      read.signature = signature;
      return;
    }
    read.signature = signature;
    const count = (n) => (info[n]?.online ? info[n].sessions.length : 0);
    const total = nodes.reduce((sum, n) => sum + count(n), 0);
    const ready = nodes.length && nodes.every((n) => info[n]?.online);
    area.innerHTML =
      `<section><h2>活动 SSH 会话 · ${esc(username)} · ${total} 条在线</h2>
      <p>退出连接会结束会话中的任务。按节点退出会结束该用户在该节点的全部任务，包括后台任务。</p>
      <button data-update>刷新</button> <small>每 5 秒自动更新</small> <button data-bulk="all" ${ready ? "" : "disabled"}>退出所有计算节点并结束任务</button>
      <p role="status">${esc(notice)}</p>` +
      nodes
        .map((n) => {
          const x = info[n];
          if (!x?.online) return `<p>${esc(nodeLabel(n))} · 暂无有效回执</p>`;
          return (
            `<article><div class="record"><strong>${esc(nodeLabel(n))} · ${count(n)} 条</strong>
          <button data-bulk="${esc(n)}">退出此节点并结束任务</button></div>` +
            x.sessions
              .map(
                (
                  r,
                ) => `<div class="record"><span>${esc(r.ip || "未知来源")} · ${r.external ? "外网" : "内网"} · ${stamp(r.at)}<br>${esc(cred(r))} · ${esc(r.id.slice(0, 8))}</span>
          <button data-node="${esc(n)}" data-close="${esc(r.id)}">退出此会话</button></div>`,
              )
              .join("") +
            "</article>"
          );
        })
        .join("") +
      results
        .slice(0, 4)
        .map(
          (r) =>
            `<small class="record">${esc(nodeLabel(r.node))} · ${stamp(r.at)} · ${r.kind === "all" ? "全部任务" : "单条"} · ${esc(displayResult(r.result))}</small>`,
        )
        .join("") +
      "</section>";
    area.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      ev.stopPropagation();
      const d = btn.dataset;
      if ("update" in d) return loadSSH(area, subject);
      const node = d.bulk || d.node;
      const label = node === "all" ? "所有计算节点" : nodeLabel(node);
      if (
        !confirm(
          username +
            " · " +
            label +
            (d.bulk
              ? "：强制退出并结束该用户全部任务？未保存的数据可能丢失。"
              : "：退出此 SSH 会话并结束会话内任务？复用连接也会断开。"),
        )
      )
        return;
      clearTimeout(sshReads.get(area)?.timer);
      sshReads.delete(area);
      area.inert = true;
      let message;
      try {
        await request(d.bulk ? "close-node" : "close-session", {
          ...payload,
          node,
          ...(d.close ? { id: d.close } : {}),
        });
        message = "已提交，等待节点回执。";
      } catch (error) {
        message = error.message;
      } finally {
        area.inert = false;
      }
      await loadSSH(area, subject, message);
    };
  } catch (error) {
    if (current()) area.textContent = error.message;
  } finally {
    again();
  }
}

function appIcon(title) {
  return (
    {
      "Cube AI": "ai",
      "Leaf · Overleaf": "overleaf",
      "Cube Usage": "usage",
      "Cube IAM": "shield",
      BMC: "settings",
    }[title] || "cube"
  );
}
const destinations = {
  apps: ["grid", "我的应用"],
  account: ["user", "账户与安全"],
  permissions: ["shield", "生效权限"],
  linked: ["usage", "关联与用量"],
  web: ["system", "服务会话"],
  ssh: ["terminal", "SSH 会话"],
  connect: ["server", "连接配置"],
  keys: ["key", "SSH 公钥"],
  history: ["history", "操作记录"],
};
function personalNav() {
  $("#personal-nav").innerHTML =
    '<div class="who">' +
    (state.avatar ? '<canvas class="portrait" width="112" height="112" aria-label="头像"></canvas>' : cubeIcon("user")) +
    "<div><strong>" + esc(state.name) + "</strong>" +
    (state.name !== state.username ? "<small>" + esc(state.username) + "</small>" : "") +
    "</div></div>" +
    Object.entries(destinations)
      .filter(
        ([k]) =>
          k === "apps" ||
          (k === "web" && state.iam) ||
          document.querySelector('#profile [data-page="' + k + '"]'),
      )
      .map(
        ([k, [icon, label]]) =>
          '<a href="#' + k + '">' + cubeIcon(icon) + label + "</a>",
      )
      .join("");
  paintAvatar();
}
function showPersonal() {
  if ($("#workspace").hidden) return;
  const links = Array.from(document.querySelectorAll("#personal-nav a"));
  const selected = links.find((a) => a.hash === location.hash) || links[0];
  if (!selected) return;
  const key = selected.hash.slice(1);
  for (const a of links) {
    if (a === selected) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  $("#mine").hidden = key !== "apps";
  $("#web-sessions").hidden = key !== "web";
  $("#profile").hidden = ["apps", "web"].includes(key);
  for (const pane of document.querySelectorAll("#profile > [data-page]"))
    pane.hidden = pane.dataset.page !== key;
  const ssh = $("#ssh-mine");
  if (ssh && key === "ssh" && !ssh.inert) loadSSH(ssh);
  else if (ssh) {
    clearTimeout(sshReads.get(ssh)?.timer);
    sshReads.delete(ssh);
  }
}
window.addEventListener("hashchange", showPersonal);

function identityControls() {
  return `<div class="profile-fields">
    <div class="portrait-tools">
      <canvas class="portrait" width="112" height="112" aria-label="个人头像"></canvas>
      <input id="photo-file" type="file" accept="image/jpeg,image/png,image/webp" hidden>
      <button id="photo-pick">上传头像</button><button id="photo-clear">移除头像</button>
    </div>
    <div class="name-row"><label>名称<input id="my-name" maxlength="64" value="${esc(state.name)}"></label>
      <button id="name-save">保存名称</button></div>
    <small>用户名　${esc(state.username)}</small>
    <span id="identity-status" role="status"></span></div>`;
}
function paintAvatar() {
  for (const canvas of document.querySelectorAll(".portrait")) {
    canvas.hidden = !state.avatar;
    if (!state.avatar) continue;
    const ctx = canvas.getContext("2d");
    const frame = ctx.createImageData(112,112);
    const rgb = atob(state.avatar);
    for (let i=0,j=0;i<frame.data.length;i+=4) {
      for (let c=0;c<3;c++) frame.data[i+c] = rgb.charCodeAt(j++);
      frame.data[i+3] = 255;
    }
    ctx.putImageData(frame,0,0);
  }
  if ($("#photo-clear")) $("#photo-clear").hidden = !state.avatar;
}
function setupIdentity() {
  const status = $("#identity-status");
  const file = $("#photo-file");
  const panel = $(".profile-fields");
  async function save(route, read) {
    panel.inert = true;
    status.textContent = "保存中…";
    try {
      const value = await read();
      Object.assign(state, await request(route, {value}));
      $("#my-name").value = state.name;
      personalNav();
      showPersonal();
      status.textContent = "已保存";
    } catch (e) {
      status.textContent = e.message;
    } finally {
      panel.inert = false;
      file.value = "";
    }
  }
  $("#name-save").onclick = () => save("display-name", () => $("#my-name").value);
  $("#photo-clear").onclick = () => save("avatar", () => "");
  $("#photo-pick").onclick = () => file.click();
  file.onchange = () => {
    const picture = file.files[0];
    if (!picture) return;
    save("avatar", async () => {
      if (!["image/jpeg","image/png","image/webp"].includes(picture.type) || picture.size > 8*1024*1024)
        throw Error("请选择不超过 8 MB 的 JPG、PNG 或 WebP 图片");
      const image = await createImageBitmap(picture);
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 112;
      const ctx = canvas.getContext("2d");
      const side = Math.min(image.width,image.height);
      ctx.fillStyle = "#fff";
      ctx.fillRect(0,0,112,112);
      ctx.drawImage(image,(image.width-side)/2,(image.height-side)/2,side,side,0,0,112,112);
      image.close();
      const pixels = ctx.getImageData(0,0,112,112).data;
      let rgb = "";
      for (let i=0;i<pixels.length;i+=4) rgb += String.fromCharCode(pixels[i],pixels[i+1],pixels[i+2]);
      return btoa(rgb);
    });
  };
}
