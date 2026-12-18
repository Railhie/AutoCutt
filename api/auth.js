var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  try {
    return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
  } catch (e) {
    throw mod = 0, e;
  }
};

// lib/adapter.js
var require_adapter = __commonJS({
  "lib/adapter.js"(exports2, module2) {
    module2.exports = (handler2) => async (req, res) => {
      let body = req.body;
      if (Buffer.isBuffer(body)) body = body.toString("utf8");
      else if (body && typeof body === "object") body = JSON.stringify(body);
      else if (typeof body !== "string") body = "";
      let out;
      try {
        out = await handler2({ httpMethod: req.method, body, headers: req.headers || {} });
      } catch (e) {
        out = { statusCode: 500, headers: { "content-type": "application/json" }, body: JSON.stringify({ error: "Server error" }) };
      }
      res.statusCode = out.statusCode || 200;
      for (const [k, v] of Object.entries(out.headers || {})) res.setHeader(k, v);
      res.end(out.body || "");
    };
  }
});

// lib/auth.js
var require_auth = __commonJS({
  "lib/auth.js"(exports2, module2) {
    var crypto = require("crypto");
    var fs = require("fs");
    var os = require("os");
    var path = require("path");
    var TOKEN_DAYS = 7;
    var MAX_FAILS = 5;
    var LOCK_MS = 10 * 60 * 1e3;
    var HttpError = class extends Error {
      constructor(status, message) {
        super(message);
        this.status = status;
      }
    };
    function fileStore() {
      const file = path.join(os.tmpdir(), "autocut-auth-dev.json");
      const read = () => {
        try {
          return JSON.parse(fs.readFileSync(file, "utf8"));
        } catch {
          return {};
        }
      };
      const write = (d) => fs.writeFileSync(file, JSON.stringify(d));
      return {
        get: async (k) => read()[k] || null,
        set: async (k, v) => {
          const d = read();
          d[k] = v;
          write(d);
        },
        del: async (k) => {
          const d = read();
          delete d[k];
          write(d);
        },
        keys: async (prefix) => Object.keys(read()).filter((k) => k.startsWith(prefix))
      };
    }
    function redisConfig() {
      const env = process.env;
      const find = (names, re) => {
        for (const n of names) if (env[n]) return env[n];
        const k = Object.keys(env).find((x) => re.test(x) && env[x]);
        return k ? env[k] : "";
      };
      const url = find(["KV_REST_API_URL", "UPSTASH_REDIS_REST_URL"], /(KV_REST_API_URL|UPSTASH_REDIS_REST_URL)$/);
      const token = find(["KV_REST_API_TOKEN", "UPSTASH_REDIS_REST_TOKEN"], /(KV_REST_API_TOKEN|UPSTASH_REDIS_REST_TOKEN)$/);
      return url && token ? { url: url.replace(/\/+$/, ""), token } : null;
    }
    function redisStore(c) {
      const cmd = async (args) => {
        let r;
        try {
          r = await fetch(c.url, { method: "POST", headers: { authorization: "Bearer " + c.token, "content-type": "application/json" }, body: JSON.stringify(args) });
        } catch {
          throw new HttpError(500, "Could not reach the database.");
        }
        const j = await r.json().catch(() => ({}));
        if (!r.ok || j.error) throw new HttpError(500, "Database error: " + String(j.error || r.status).slice(0, 120));
        return j.result;
      };
      const glob = (s) => s.replace(/[\\*?\[\]]/g, "\\$&");
      return {
        get: async (k) => {
          const v = await cmd(["GET", k]);
          if (v == null) return null;
          try {
            return JSON.parse(v);
          } catch {
            return null;
          }
        },
        set: async (k, v) => {
          await cmd(["SET", k, JSON.stringify(v)]);
        },
        del: async (k) => {
          await cmd(["DEL", k]);
        },
        keys: async (prefix) => {
          const out = [];
          let cur = "0";
          do {
            const r = await cmd(["SCAN", cur, "MATCH", glob(prefix) + "*", "COUNT", "500"]);
            cur = String(r[0]);
            out.push(...r[1]);
          } while (cur !== "0");
          return [...new Set(out)];
        }
      };
    }
    async function getDb() {
      const c = redisConfig();
      if (c) return redisStore(c);
      if (process.env.VERCEL) throw new HttpError(500, "The database is not set up. In Vercel open Storage > Marketplace > Upstash Redis, connect it to this project, then redeploy.");
      return fileStore();
    }
    var scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 64, (e, k) => e ? rej(e) : res(k)));
    async function hashPassword(pw) {
      const salt = crypto.randomBytes(16).toString("hex");
      return { salt, hash: (await scrypt(pw, salt)).toString("hex") };
    }
    async function checkPassword(pw, user) {
      const got = await scrypt(pw, user ? user.salt : "0".repeat(32));
      if (!user) return false;
      const want = Buffer.from(user.hash, "hex");
      return want.length === got.length && crypto.timingSafeEqual(want, got);
    }
    function sameText(a, b) {
      const x = Buffer.from(String(a)), y = Buffer.from(String(b));
      return x.length === y.length && crypto.timingSafeEqual(x, y);
    }
    var b64u = (b) => Buffer.from(b).toString("base64url");
    function secret() {
      const s = process.env.SESSION_SECRET;
      if (!s || s.length < 16) throw new HttpError(500, "The site owner must add SESSION_SECRET (16+ random characters) in Vercel > Project Settings > Environment Variables, then redeploy.");
      return s;
    }
    var mac = (body) => crypto.createHmac("sha256", secret()).update(body).digest("base64url");
    function makeToken(user) {
      const body = b64u(JSON.stringify({ e: user.email, exp: Date.now() + TOKEN_DAYS * 864e5 }));
      return body + "." + mac(body);
    }
    function readToken(t) {
      if (typeof t !== "string" || t.length > 2e3) return null;
      const [body, sig] = t.split(".");
      if (!body || !sig || !sameText(sig, mac(body))) return null;
      try {
        const p = JSON.parse(Buffer.from(body, "base64url").toString());
        return p.exp > Date.now() ? p : null;
      } catch {
        return null;
      }
    }
    var ukey = (email) => "user/" + encodeURIComponent(email);
    var cleanEmail = (e) => String(e || "").trim().toLowerCase();
    var validEmail = (e) => e.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
    var publicUser = (u) => ({ email: u.email, name: u.name, role: u.role, disabled: !!u.disabled, created: u.created, lastLogin: u.lastLogin || null });
    var getUser = (db, email) => db.get(ukey(email));
    var saveUser = (db, u) => db.set(ukey(u.email), u);
    async function allUsers(db) {
      const keys = await db.keys("user/");
      return (await Promise.all(keys.map((k) => db.get(k)))).filter(Boolean).sort((a, b) => a.created - b.created);
    }
    async function getSettings(db) {
      return Object.assign({ openSignup: true }, await db.get("settings"));
    }
    function checkNewPassword(pw) {
      if (typeof pw !== "string" || pw.length < 8) throw new HttpError(400, "The password needs at least 8 characters.");
      if (pw.length > 200) throw new HttpError(400, "The password is too long.");
    }
    async function newUser(db, { email, name, password, role }) {
      email = cleanEmail(email);
      if (!validEmail(email)) throw new HttpError(400, "That email address does not look right.");
      checkNewPassword(password);
      if (await getUser(db, email)) throw new HttpError(409, "That email already has an account.");
      const h = await hashPassword(password);
      const u = { email, name: String(name || "").trim().slice(0, 60) || email.split("@")[0], role: role === "admin" ? "admin" : "user", salt: h.salt, hash: h.hash, created: Date.now(), disabled: false };
      await saveUser(db, u);
      return u;
    }
    async function requireUser(event, db, role) {
      const h = event.headers && (event.headers.authorization || event.headers.Authorization) || "";
      const p = readToken(h.replace(/^Bearer\s+/i, ""));
      const u = p && await getUser(db, p.e);
      if (!u || u.disabled) throw new HttpError(401, "Please sign in again.");
      if (role === "admin" && u.role !== "admin") throw new HttpError(403, "Admins only.");
      return u;
    }
    module2.exports = { HttpError, redisConfig, getDb, hashPassword, checkPassword, sameText, makeToken, cleanEmail, validEmail, publicUser, getUser, saveUser, allUsers, getSettings, checkNewPassword, newUser, requireUser, MAX_FAILS, LOCK_MS };
  }
});

// lib/handlers/auth.js
var require_auth2 = __commonJS({
  "lib/handlers/auth.js"(exports2) {
    var A = require_auth();
    var reply = (status, body) => ({ statusCode: status, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(body) });
    var actions = {
      // public: what the sign-in screen needs
      async config(db) {
        const s = await A.getSettings(db);
        const users = await A.allUsers(db);
        return { openSignup: s.openSignup, firstAccountIsAdmin: !process.env.ADMIN_EMAIL && users.length === 0 };
      },
      async register(db, req) {
        const s = await A.getSettings(db), users = await A.allUsers(db);
        const first = !process.env.ADMIN_EMAIL && users.length === 0;
        if (!s.openSignup && !first) throw new A.HttpError(403, "New accounts are closed. Ask the admin to create one for you.");
        const u = await A.newUser(db, { email: req.email, name: req.name, password: req.password, role: first ? "admin" : "user" });
        u.lastLogin = Date.now();
        await A.saveUser(db, u);
        return { token: A.makeToken(u), user: A.publicUser(u) };
      },
      async login(db, req) {
        const email = A.cleanEmail(req.email), pw = typeof req.password === "string" ? req.password : "";
        let u = await A.getUser(db, email);
        const envAdmin = process.env.ADMIN_EMAIL && A.cleanEmail(process.env.ADMIN_EMAIL) === email && process.env.ADMIN_PASSWORD && A.sameText(pw, process.env.ADMIN_PASSWORD);
        if (envAdmin) {
          const h = await A.hashPassword(pw);
          u = Object.assign(u || { email, name: "Admin", created: Date.now() }, { role: "admin", disabled: false, salt: h.salt, hash: h.hash, fails: 0, lockUntil: 0 });
        } else {
          if (u && u.lockUntil > Date.now()) throw new A.HttpError(429, "Too many wrong tries. Wait a few minutes and try again.");
          const ok = await A.checkPassword(pw, u);
          if (!ok) {
            if (u) {
              u.fails = (u.fails || 0) + 1;
              if (u.fails >= A.MAX_FAILS) {
                u.lockUntil = Date.now() + A.LOCK_MS;
                u.fails = 0;
              }
              await A.saveUser(db, u);
            }
            throw new A.HttpError(401, "Wrong email or password.");
          }
          if (u.disabled) throw new A.HttpError(403, "This account is disabled. Ask the admin.");
          u.fails = 0;
          u.lockUntil = 0;
        }
        u.lastLogin = Date.now();
        await A.saveUser(db, u);
        return { token: A.makeToken(u), user: A.publicUser(u) };
      },
      async me(db, req, event) {
        const u = await A.requireUser(event, db);
        return { user: A.publicUser(u) };
      },
      async changePassword(db, req, event) {
        const u = await A.requireUser(event, db);
        if (!await A.checkPassword(String(req.current || ""), u)) throw new A.HttpError(401, "Your current password is wrong.");
        A.checkNewPassword(req.password);
        Object.assign(u, await A.hashPassword(req.password));
        await A.saveUser(db, u);
        return { ok: true };
      },
      /* ---- admin only ---- */
      async adminList(db, req, event) {
        await A.requireUser(event, db, "admin");
        return { users: (await A.allUsers(db)).map(A.publicUser), settings: await A.getSettings(db) };
      },
      async adminCreate(db, req, event) {
        await A.requireUser(event, db, "admin");
        const u = await A.newUser(db, req);
        return { user: A.publicUser(u) };
      },
      async adminUpdate(db, req, event) {
        const me = await A.requireUser(event, db, "admin");
        const u = await A.getUser(db, A.cleanEmail(req.email));
        if (!u) throw new A.HttpError(404, "No such user.");
        const self = u.email === me.email;
        if (typeof req.role === "string") {
          if (self && req.role !== "admin") throw new A.HttpError(400, "You cannot remove your own admin rights.");
          u.role = req.role === "admin" ? "admin" : "user";
        }
        if (typeof req.disabled === "boolean") {
          if (self && req.disabled) throw new A.HttpError(400, "You cannot disable your own account.");
          u.disabled = req.disabled;
        }
        if (typeof req.name === "string" && req.name.trim()) u.name = req.name.trim().slice(0, 60);
        if (req.password) {
          A.checkNewPassword(req.password);
          Object.assign(u, await A.hashPassword(req.password));
          u.fails = 0;
          u.lockUntil = 0;
        }
        const others = (await A.allUsers(db)).filter((x) => x.email !== u.email && x.role === "admin" && !x.disabled);
        if (!others.length && !(u.role === "admin" && !u.disabled)) throw new A.HttpError(400, "There must always be one active admin.");
        await A.saveUser(db, u);
        return { user: A.publicUser(u) };
      },
      async adminDelete(db, req, event) {
        const me = await A.requireUser(event, db, "admin");
        const email = A.cleanEmail(req.email);
        if (email === me.email) throw new A.HttpError(400, "You cannot delete your own account.");
        if (!await A.getUser(db, email)) throw new A.HttpError(404, "No such user.");
        await db.del("user/" + encodeURIComponent(email));
        const idx = await db.get("projidx/" + encodeURIComponent(email)) || [];
        for (const x of idx) await db.del("proj/" + encodeURIComponent(email) + "/" + x.id);
        await db.del("projidx/" + encodeURIComponent(email));
        return { ok: true };
      },
      async adminSettings(db, req, event) {
        await A.requireUser(event, db, "admin");
        const s = Object.assign(await A.getSettings(db), { openSignup: !!req.openSignup });
        await db.set("settings", s);
        return { settings: s };
      }
    };
    exports2.handler = async (event) => {
      if (event.httpMethod !== "POST") return reply(405, { error: "POST only" });
      let req;
      try {
        req = JSON.parse(event.body || "{}");
      } catch {
        return reply(400, { error: "Bad JSON" });
      }
      const fn = typeof req.action === "string" && Object.prototype.hasOwnProperty.call(actions, req.action) ? actions[req.action] : null;
      if (!fn) return reply(400, { error: "Unknown action" });
      try {
        const db = await A.getDb(event);
        return reply(200, await fn(db, req, event));
      } catch (e) {
        if (e instanceof A.HttpError) return reply(e.status, { error: e.message });
        return reply(500, { error: "Server error" });
      }
    };
  }
});

// api/auth.js
var wrap = require_adapter();
var { handler } = require_auth2();
module.exports = wrap(handler);
