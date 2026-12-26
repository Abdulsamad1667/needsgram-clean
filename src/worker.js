const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization',
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...CORS },
  });

const uid = (prefix = 'id') =>
  prefix + '_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 8);

const normPhone = (p = '') => {
  let d = String(p).replace(/\D/g, '');
  if (d.startsWith('0')) d = '234' + d.slice(1);
  return /^234\d{10}$/.test(d) ? d : null;
};

async function hashPass(password, saltHex) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

function randomHex(len = 16) {
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}
function bytesToHex(b) {
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
}
function hexToBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function b64url(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  let s = '';
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fromB64url(s) {
  const pad = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function signToken(payload, secret) {
  const body = b64url(JSON.stringify(payload));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body)));
  return body + '.' + b64url(sig);
}

async function verifyToken(token, secret) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('HMAC', key, fromB64url(sig), new TextEncoder().encode(body));
  if (!ok) return null;
  const data = JSON.parse(new TextDecoder().decode(fromB64url(body)));
  if (data.exp && Date.now() > data.exp) return null;
  return data;
}

async function getAuth(req, env) {
  const h = req.headers.get('Authorization') || '';
  if (!h.startsWith('Bearer ')) return null;
  const secret = env.AUTH_SECRET || 'needsgram-dev-secret-change-me';
  return verifyToken(h.slice(7).trim(), secret);
}
export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const secret = env.AUTH_SECRET || 'needsgram-dev-secret-change-me';
    const DB = env.DB;
    if (!DB) return json({ error: 'Missing DB binding' }, 500);

    try {
      // Health
      if (req.method === 'GET' && path === '/api/health') return json({ ok: true });

      // Auth: Register
      if (req.method === 'POST' && path === '/api/auth/register') {
        const b = await req.json();
        const phone = normPhone(b.phone);
        const name = String(b.name || '').trim();
        const pw = String(b.password || '');
        if (!name || !phone || pw.length < 6) return json({ error: 'Invalid registration details' }, 400);
        const exists = await DB.prepare('SELECT uid FROM customers WHERE phone = ?').bind(phone).first();
        if (exists) return json({ error: 'auth/email-already-in-use' }, 409);
        const id = uid('u');
        const salt = randomHex(16);
        const password_hash = await hashPass(pw, salt);
        const joined = new Date().toLocaleString();
        await DB.prepare('INSERT INTO customers (uid,phone,name,password_hash,salt,joined) VALUES (?,?,?,?,?,?)')
          .bind(id, phone, name, password_hash, salt, joined).run();
        const user = { uid: id, phone, name, role: 'customer' };
        const token = await signToken({ ...user, exp: Date.now() + 7 * 864e5 }, secret);
        return json({ token, user });
      }

      // Auth: Customer Login
      if (req.method === 'POST' && path === '/api/auth/login') {
        const b = await req.json();
        const phone = normPhone(b.phone);
        const pw = String(b.password || '');
        const row = await DB.prepare('SELECT * FROM customers WHERE phone = ?').bind(phone).first();
        if (!row) return json({ error: 'auth/invalid-credential' }, 401);
        const h = await hashPass(pw, row.salt);
        if (h !== row.password_hash) return json({ error: 'auth/invalid-credential' }, 401);
        const user = { uid: row.uid, phone: row.phone, name: row.name, role: 'customer' };
        const token = await signToken({ ...user, exp: Date.now() + 7 * 864e5 }, secret);
        return json({ token, user });
      }

      // Auth: Admin Login
      if (req.method === 'POST' && path === '/api/auth/admin-login') {
        const b = await req.json();
        const email = String(b.email || '').trim().toLowerCase();
        const pw = String(b.password || '');
        const wantEmail = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
        const wantPass = String(env.ADMIN_PASSWORD || '');
        if (!wantEmail || !wantPass) return json({ error: 'Admin credentials not configured' }, 500);
        if (email !== wantEmail || pw !== wantPass) return json({ error: 'Invalid admin credentials' }, 401);
        const user = { uid: 'admin', email: wantEmail, role: 'admin' };
        const token = await signToken({ ...user, exp: Date.now() + 24 * 3600e3 }, secret);
        return json({ token, user });
      }

      // Public Bootstrap (products, announcements, banners, settings)
      if (req.method === 'GET' && path === '/api/bootstrap') {
        const prods = (await DB.prepare('SELECT * FROM products ORDER BY rowid DESC').all()).results || [];
        const anns = (await DB.prepare('SELECT * FROM announcements ORDER BY rowid DESC').all()).results || [];
        const banners = (await DB.prepare('SELECT * FROM banners ORDER BY sort_order ASC, rowid ASC').all()).results || [];
        const sRows = (await DB.prepare('SELECT * FROM settings').all()).results || [];
        const settings = {};
        for (const r of sRows) {
          try { settings[r.key] = JSON.parse(r.value_json); } catch { settings[r.key] = r.value_json; }
        }
        return json({
          products: prods.map((p) => ({ ...p, old: p.old_price })),
          announcements: anns,
          banners,
          settings,
        });
      }

      // Product extra images
      const imgMatch = path.match(/^\/api\/products\/([-\w]+)\/images$/);
      if (req.method === 'GET' && imgMatch) {
        const row = await DB.prepare('SELECT images_json FROM product_images WHERE product_id = ?').bind(imgMatch[1]).first();
        return json({ images: row ? JSON.parse(row.images_json) : [] });
      }

      // Requests (customer create, admin list)
      if (path === '/api/requests') {
        if (req.method === 'POST') {
          const authUser = await getAuth(req, env);
          const b = await req.json();
          if (!b.product || !b.phone) return json({ error: 'Missing fields' }, 400);
          const id = uid('req');
          const time = new Date().toLocaleString();
          await DB.prepare('INSERT INTO requests (id,uid,product,name,phone,time) VALUES (?,?,?,?,?,?)')
            .bind(id, authUser?.uid || null, String(b.product).trim(), String(b.name || '').trim(), String(b.phone).trim(), time).run();
          return json({ id, ok: true });
        }
        if (req.method === 'GET') {
          const authUser = await getAuth(req, env);
          if (authUser?.role !== 'admin') return json({ error: 'Forbidden' }, 403);
          const rows = (await DB.prepare('SELECT * FROM requests ORDER BY rowid DESC').all()).results || [];
          return json({ requests: rows });
        }
      }

      // Orders (customer list own, admin list all, customer create)
      if (path === '/api/orders') {
        const authUser = await getAuth(req, env);
        if (!authUser) return json({ error: 'Unauthorized' }, 401);
        if (req.method === 'GET') {
          const rows = authUser.role === 'admin'
            ? (await DB.prepare('SELECT * FROM orders ORDER BY rowid DESC').all()).results || []
            : (await DB.prepare('SELECT * FROM orders WHERE uid = ? ORDER BY rowid DESC').bind(authUser.uid).all()).results || [];
          const orders = rows.map((o) => ({
            ...o,
            lines: JSON.parse(o.lines_json || '[]'),
            items: JSON.parse(o.items_json || '[]'),
            payTo: o.pay_to_json ? JSON.parse(o.pay_to_json) : null,
            deliveryFee: o.delivery_fee === 'calculating' ? 'calculating' : Number(o.delivery_fee),
            paymentClaimed: !!o.payment_claimed,
            paid: !!o.paid,
            hasNewCustomerMsg: !!o.has_new_customer_msg,
            hasNewAdminReply: !!o.has_new_admin_reply,
            createdAt: o.created_at,
          }));
          return json({ orders });
        }
        if (req.method === 'POST') {
          const b = await req.json();
          if (!b.customer || !b.phone || !b.address || !b.area || !Array.isArray(b.lines) || !b.lines.length) {
            return json({ error: 'Invalid order' }, 400);
          }
          const subtotal = b.lines.reduce((t, l) => t + Number(l.price || 0) * Number(l.qty || 1), 0);
          const id = uid('ord');
          const createdAt = new Date().toLocaleString();
          await DB.prepare(`INSERT INTO orders
            (id,uid,customer,phone,address,area,lines_json,items_json,subtotal,delivery_fee,total,pay_to_json,payment_claimed,paid,status,has_new_customer_msg,has_new_admin_reply,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,'calculating',?,NULL,0,0,'Awaiting Payment',0,0,?)`)
            .bind(
              id, authUser.uid, String(b.customer).trim(), String(b.phone).trim(),
              String(b.address).trim(), String(b.area).trim(),
              JSON.stringify(b.lines), JSON.stringify(b.lines.map((l) => l.name)),
              subtotal, subtotal, createdAt
            ).run();
          return json({ id, ok: true });
        }
      }

      // Order actions (pay-claim, admin set-fee, admin status, admin confirm-pay)
      const ordMatch = path.match(/^\/api\/orders\/([-\w]+)\/(pay-claim|fee|status|confirm-pay)$/);
      if (req.method === 'PATCH' && ordMatch) {
        const authUser = await getAuth(req, env);
        if (!authUser) return json({ error: 'Unauthorized' }, 401);
        const [, id, action] = ordMatch;
        const order = await DB.prepare('SELECT * FROM orders WHERE id = ?').bind(id).first();
        if (!order) return json({ error: 'Not found' }, 404);

        if (action === 'pay-claim') {
          if (authUser.role !== 'admin' && order.uid !== authUser.uid) return json({ error: 'Forbidden' }, 403);
          await DB.prepare('UPDATE orders SET payment_claimed = 1, has_new_customer_msg = 1 WHERE id = ?').bind(id).run();
          return json({ ok: true });
        }
        if (authUser.role !== 'admin') return json({ error: 'Forbidden' }, 403);

        if (action === 'fee') {
          const b = await req.json();
          const fee = Number(b.deliveryFee);
          if (Number.isNaN(fee) || fee < 0) return json({ error: 'Invalid fee' }, 400);
          const payRow = await DB.prepare("SELECT value_json FROM settings WHERE key = 'payment'").first();
          const payTo = payRow ? JSON.parse(payRow.value_json) : null;
          if (!payTo || !payTo.acc) return json({ error: 'Payment account not set' }, 400);
          const total = Number(order.subtotal) + fee;
          await DB.prepare(`UPDATE orders
            SET delivery_fee = ?, total = ?, pay_to_json = ?, status = 'Order Processing', has_new_admin_reply = 1
            WHERE id = ?`)
            .bind(String(fee), total, JSON.stringify(payTo), id).run();
          return json({ ok: true });
        }
        if (action === 'status') {
          const b = await req.json();
          await DB.prepare('UPDATE orders SET status = ?, has_new_admin_reply = 1 WHERE id = ?')
            .bind(String(b.status || 'Order Processing'), id).run();
          return json({ ok: true });
        }
        if (action === 'confirm-pay') {
          await DB.prepare("UPDATE orders SET paid = 1, status = 'Order Processing', has_new_admin_reply = 1 WHERE id = ?")
            .bind(id).run();
          return json({ ok: true });
        }
      }

      // Order chat
      const chatMatch = path.match(/^\/api\/orders\/([-\w]+)\/messages$/);
      if (chatMatch) {
        const authUser = await getAuth(req, env);
        if (!authUser) return json({ error: 'Unauthorized' }, 401);
        const id = chatMatch[1];
        const order = await DB.prepare('SELECT uid FROM orders WHERE id = ?').bind(id).first();
        if (!order) return json({ error: 'Not found' }, 404);
        if (authUser.role !== 'admin' && order.uid !== authUser.uid) return json({ error: 'Forbidden' }, 403);

        if (req.method === 'GET') {
          const rows = (await DB.prepare('SELECT * FROM order_chats WHERE order_id = ? ORDER BY rowid ASC').bind(id).all()).results || [];
          return json({ messages: rows.map((m) => ({ ...m, from: m.sender })) });
        }
        if (req.method === 'POST') {
          const b = await req.json();
          const text = String(b.text || '').trim();
          if (!text) return json({ error: 'Empty message' }, 400);
          const sender = authUser.role === 'admin' ? 'admin' : 'customer';
          const time = new Date().toLocaleString();
          await DB.prepare('INSERT INTO order_chats (id,order_id,sender,text,time) VALUES (?,?,?,?,?)')
            .bind(uid('msg'), id, sender, text, time).run();
          if (sender === 'admin') {
            await DB.prepare('UPDATE orders SET has_new_admin_reply = 1, has_new_customer_msg = 0 WHERE id = ?').bind(id).run();
          } else {
            await DB.prepare('UPDATE orders SET has_new_customer_msg = 1, has_new_admin_reply = 0 WHERE id = ?').bind(id).run();
          }
          return json({ ok: true });
        }
      }

      // Admin-only routes
      const authUser = await getAuth(req, env);
      if (authUser?.role !== 'admin') return json({ error: 'Forbidden' }, 403);

      if (req.method === 'GET' && path === '/api/admin/stats') {
        const c = await DB.prepare('SELECT COUNT(*) AS cnt FROM customers').first();
        return json({ memberCount: Number(c?.cnt || 0) });
      }

      if (req.method === 'POST' && path === '/api/admin/products') {
        const b = await req.json();
        const id = uid('prd');
        const imgs = Array.isArray(b.images) ? b.images : [];
        await DB.prepare('INSERT INTO products (id,name,desc,price,old_price,cat,img,count,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
          .bind(id, b.name, b.desc || '', Number(b.price), Number(b.old ?? b.price), b.cat, b.img, imgs.length + 1, new Date().toLocaleString()).run();
        if (imgs.length) {
          await DB.prepare('INSERT INTO product_images (product_id,images_json) VALUES (?,?)').bind(id, JSON.stringify(imgs)).run();
        }
        return json({ id, ok: true });
      }

      const prdMatch = path.match(/^\/api\/admin\/products\/([-\w]+)$/);
      if (prdMatch) {
        const id = prdMatch[1];
        if (req.method === 'PATCH') {
          const b = await req.json();
          await DB.prepare('UPDATE products SET price = ?, old_price = ? WHERE id = ?')
            .bind(Number(b.price), Number(b.old ?? b.price), id).run();
          return json({ ok: true });
        }
        if (req.method === 'DELETE') {
          await DB.prepare('DELETE FROM product_images WHERE product_id = ?').bind(id).run();
          await DB.prepare('DELETE FROM products WHERE id = ?').bind(id).run();
          return json({ ok: true });
        }
      }

      if (req.method === 'POST' && path === '/api/admin/announcements') {
        const b = await req.json();
        const id = uid('ann');
        await DB.prepare('INSERT INTO announcements (id,title,text,img,time) VALUES (?,?,?,?,?)')
          .bind(id, b.title || '', b.text, b.img || '', new Date().toLocaleString()).run();
        return json({ id, ok: true });
      }
      const annMatch = path.match(/^\/api\/admin\/announcements\/([-\w]+)$/);
      if (req.method === 'DELETE' && annMatch) {
        await DB.prepare('DELETE FROM announcements WHERE id = ?').bind(annMatch[1]).run();
        return json({ ok: true });
      }

      if (req.method === 'POST' && path === '/api/admin/banners') {
        const b = await req.json();
        const id = uid('bnr');
        await DB.prepare('INSERT INTO banners (id,title,text,link,color,img,sort_order) VALUES (?,?,?,?,?,?,?)')
          .bind(id, b.title || '', b.text || '', b.link || 'all', b.color || 'orange', b.img || '', 99).run();
        return json({ id, ok: true });
      }
      const bnrMatch = path.match(/^\/api\/admin\/banners\/([-\w]+)$/);
      if (bnrMatch) {
        const id = bnrMatch[1];
        if (req.method === 'PUT') {
          const b = await req.json();
          await DB.prepare('UPDATE banners SET title=?,text=?,link=?,color=?,img=? WHERE id=?')
            .bind(b.title || '', b.text || '', b.link || 'all', b.color || 'orange', b.img || '', id).run();
          return json({ ok: true });
        }
        if (req.method === 'DELETE') {
          await DB.prepare('DELETE FROM banners WHERE id = ?').bind(id).run();
          return json({ ok: true });
        }
      }

      if (req.method === 'PUT' && path === '/api/admin/settings/service-number') {
        const b = await req.json();
        await DB.prepare("INSERT OR REPLACE INTO settings (key,value_json) VALUES ('serviceNumber',?)")
          .bind(JSON.stringify(String(b.serviceNumber || '').trim())).run();
        return json({ ok: true });
      }

      if (req.method === 'PUT' && path === '/api/admin/settings/payment') {
        const b = await req.json();
        const pay = { bank: String(b.bank || '').trim(), acc: String(b.acc || '').trim(), name: String(b.name || '').trim() };
        await DB.prepare("INSERT OR REPLACE INTO settings (key,value_json) VALUES ('payment',?)")
          .bind(JSON.stringify(pay)).run();
        await DB.prepare("UPDATE orders SET pay_to_json = ? WHERE paid = 0 AND status != 'Cancelled' AND delivery_fee != 'calculating'")
          .bind(JSON.stringify(pay)).run();
        return json({ ok: true });
      }

      return json({ error: 'Not found' }, 404);
    } catch (err) {
      return json({ error: err?.message || 'Server error' }, 500);
    }
  },
};
