import { put, list, del } from "@vercel/blob";
import { randomBytes, pbkdf2Sync, timingSafeEqual } from "node:crypto";

const NAME = /^[a-z0-9 ._-]{2,30}$/;
const ID = /^[\w-]{3,40}$/;
const hash = (pw, salt) => pbkdf2Sync(pw, salt, 100000, 32, "sha256").toString("hex");
const same = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};
const slug = (n) => n.replace(/[^a-z0-9]/g, "_");

async function all(prefix) {
  let cursor, out = [];
  do {
    const r = await list({ prefix, cursor, limit: 1000 });
    out.push(...r.blobs);
    cursor = r.cursor;
  } while (cursor);
  return out;
}
async function findUser(name) {
  for (const b of await all(`users/${slug(name)}--`)) {
    const r = await fetch(b.url);
    if (!r.ok) continue;
    const u = await r.json();
    if (u.name === name) return { u, b };
  }
  return null;
}
async function saveUser(u, old) {
  await put(`users/${slug(u.name)}--.json`, JSON.stringify(u), {
    access: "public", addRandomSuffix: true, contentType: "application/json",
  });
  if (old) await del(old.url);
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  try {
    if (req.method === "GET") {
      const since = Number(req.query.since || 0);
      const [items, gone] = await Promise.all([all("items/"), all("gone/")]);
      const latest = {}, goneAt = {};
      for (const b of items) {
        const id = b.pathname.split("/")[1], t = +new Date(b.uploadedAt);
        if (!latest[id] || t > latest[id].t) latest[id] = { t, url: b.url };
      }
      for (const b of gone) {
        const id = b.pathname.split("/")[1].replace(".json", "");
        goneAt[id] = Math.max(goneAt[id] || 0, +new Date(b.uploadedAt));
      }
      const outGone = [], out = [];
      for (const id of Object.keys(goneAt)) if (!latest[id] || goneAt[id] > latest[id].t) outGone.push(id);
      for (const [id, v] of Object.entries(latest)) {
        if (goneAt[id] && goneAt[id] > v.t) continue;
        if (v.t > since) {
          const r = await fetch(v.url);
          if (r.ok) out.push(await r.json());
        }
      }
      return res.status(200).json({ gone: outGone, items: out, now: Date.now() });
    }
    if (req.method !== "POST") return res.status(405).json({ ok: false });

    const b = req.body || {};
    const ADMIN_USER = (process.env.ADMIN_USERNAME || "admin").trim().toLowerCase();
    const ADMIN_PW = process.env.ADMIN_PASSWORD;
    const isAdmin = !!ADMIN_PW && typeof b.pw === "string" && same(b.pw, ADMIN_PW);
    const name = String(b.name || "").trim().toLowerCase();

    if (b.action === "login") {
      if (name === ADMIN_USER) return isAdmin ? res.status(200).json({ ok: true, role: "admin" }) : res.status(401).json({ ok: false });
      if (!NAME.test(name) || typeof b.pw !== "string") return res.status(401).json({ ok: false });
      const f = await findUser(name);
      if (!f || !same(hash(b.pw, f.u.salt), f.u.hash)) return res.status(401).json({ ok: false });
      f.u.tok = randomBytes(16).toString("hex");
      f.u.last = Date.now();
      await saveUser(f.u, f.b);
      return res.status(200).json({ ok: true, role: "student", tok: f.u.tok, profile: { school: f.u.school || "", age: f.u.age || "" } });
    }
    if (b.action === "signup") {
      if (!NAME.test(name) || typeof b.pw !== "string" || b.pw.length < 4 || b.pw.length > 100) return res.status(400).json({ ok: false, error: "invalid" });
      if (name === ADMIN_USER || (await findUser(name))) return res.status(409).json({ ok: false, error: "taken" });
      const salt = randomBytes(16).toString("hex"), tok = randomBytes(16).toString("hex"), now = Date.now();
      await saveUser({ name, salt, hash: hash(b.pw, salt), tok, created: now, last: now, school: "", age: "" });
      return res.status(200).json({ ok: true, tok });
    }
    if (b.action === "profile") {
      const f = NAME.test(name) ? await findUser(name) : null;
      if (!f || typeof b.tok !== "string" || !same(b.tok, f.u.tok || "")) return res.status(401).json({ ok: false });
      f.u.school = String(b.school || "").slice(0, 80);
      f.u.age = String(b.age || "").slice(0, 3);
      await saveUser(f.u, f.b);
      return res.status(200).json({ ok: true });
    }

    if (!isAdmin) return res.status(401).json({ ok: false });

    if (b.action === "users") {
      const users = [];
      for (const bl of await all("users/")) {
        const r = await fetch(bl.url);
        if (!r.ok) continue;
        const u = await r.json();
        users.push({ name: u.name, school: u.school, age: u.age, created: u.created, last: u.last });
      }
      users.sort((a, c) => (c.created || 0) - (a.created || 0));
      return res.status(200).json({ ok: true, users });
    }
    if (b.action === "save" && b.item && ID.test(b.item.id || "")) {
      const id = b.item.id, t = Date.now();
      b.item.updated = t;
      const old = await all(`items/${id}/`);
      await put(`items/${id}/${t}.json`, JSON.stringify(b.item), { access: "public", addRandomSuffix: false, contentType: "application/json" });
      if (old.length) await del(old.map((x) => x.url));
      return res.status(200).json({ ok: true, updated: t });
    }
    if (b.action === "delete" && ID.test(b.id || "")) {
      const old = await all(`items/${b.id}/`);
      if (old.length) await del(old.map((x) => x.url));
      await put(`gone/${b.id}.json`, "{}", { access: "public", addRandomSuffix: false, allowOverwrite: true, contentType: "application/json" });
      return res.status(200).json({ ok: true });
    }
    return res.status(400).json({ ok: false });
  } catch (e) {
    return res.status(500).json({ ok: false, error: String((e && e.message) || e) });
  }
      }
