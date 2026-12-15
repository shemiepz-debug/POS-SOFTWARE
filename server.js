const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const API_KEY = process.env.API_KEY || 'pos_kuwait_secret_2026';
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || 'owner1234';
const DATABASE_URL = process.env.DATABASE_URL || '';

app.use(cors());
app.use(express.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Storage Layer: PostgreSQL if DATABASE_URL is set, otherwise JSON file (/data or ./data)
let pool = null;
const DATA_DIR = fs.existsSync('/data') ? '/data' : path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'pos_store.json');

async function initStorage() {
  if (DATABASE_URL) {
    const { Pool } = require('pg');
    pool = new Pool({
      connectionString: DATABASE_URL,
      ssl: DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false }
    });
    await pool.query(`
      CREATE TABLE IF NOT EXISTS pos_shops (
        shop_id TEXT PRIMARY KEY,
        store_name TEXT NOT NULL,
        payload JSONB NOT NULL,
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    console.log('[Storage] Connected to PostgreSQL');
  } else {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    if (!fs.existsSync(DATA_FILE)) fs.writeFileSync(DATA_FILE, JSON.stringify({ shops: {} }, null, 2));
    console.log('[Storage] Using local JSON file:', DATA_FILE);
  }
}

async function saveShop(shopId, storeName, payload) {
  const now = new Date().toISOString();
  if (pool) {
    await pool.query(
      `INSERT INTO pos_shops (shop_id, store_name, payload, updated_at)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (shop_id) DO UPDATE SET store_name = $2, payload = $3, updated_at = $4`,
      [shopId, storeName || shopId, JSON.stringify(payload), now]
    );
  } else {
    const data = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    data.shops[shopId] = { shopId, storeName: storeName || shopId, payload, updatedAt: now };
    fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
  }
  return now;
}

async function getShop(shopId) {
  if (pool) {
    const res = await pool.query('SELECT shop_id, store_name, payload, updated_at FROM pos_shops WHERE shop_id = $1', [shopId]);
    if (!res.rows.length) return null;
    const r = res.rows[0];
    return { shopId: r.shop_id, storeName: r.store_name, payload: r.payload, updatedAt: r.updated_at };
  } else {
    const data = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return data.shops[shopId] || null;
  }
}

async function getAllShops() {
  if (pool) {
    const res = await pool.query('SELECT shop_id, store_name, payload, updated_at FROM pos_shops ORDER BY updated_at DESC');
    return res.rows.map(r => ({ shopId: r.shop_id, storeName: r.store_name, payload: r.payload, updatedAt: r.updated_at }));
  } else {
    const data = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return Object.values(data.shops || {});
  }
}

// Middleware: API Key Auth for POS Sync
function requireApiKey(req, res, next) {
  const key = req.headers['x-api-key'] || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (key !== API_KEY) return res.status(401).json({ ok: false, error: 'Invalid API Key' });
  next();
}

// Middleware: Owner Auth for Live Dashboard
function requireOwner(req, res, next) {
  const pass = req.headers['x-owner-password'] || req.query.password || '';
  if (pass !== OWNER_PASSWORD && pass !== API_KEY) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  next();
}

// 1. Health / Connection Test
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'POS Tracker Server',
    storage: pool ? 'postgresql' : 'json-file',
    time: new Date().toISOString()
  });
});

// 2. POS Push Sync
app.post('/api/sync/push', requireApiKey, async (req, res) => {
  try {
    const { shopId, storeName, db } = req.body || {};
    if (!shopId || !db) return res.status(400).json({ ok: false, error: 'shopId and db are required' });
    const updatedAt = await saveShop(shopId, storeName || db.settings?.storeName || shopId, db);
    res.json({ ok: true, shopId, updatedAt });
  } catch (err) {
    console.error('Push error:', err);
    res.status(500).json({ ok: false, error: err.message });
  }
});

// 3. POS Pull Sync
app.get('/api/sync/pull/:shopId', requireApiKey, async (req, res) => {
  try {
    const shop = await getShop(req.params.shopId);
    if (!shop) return res.status(404).json({ ok: false, error: 'Shop not found' });
    res.json({ ok: true, ...shop });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// 4. Owner Live Summary
app.get('/api/owner/summary', requireOwner, async (req, res) => {
  try {
    const shops = await getAllShops();
    const selectedId = req.query.shopId || 'all';
    const filtered = selectedId === 'all' ? shops : shops.filter(s => s.shopId === selectedId);

    const todayStr = new Date().toDateString();
    let totalSales = 0, todaySales = 0, cashTotal = 0, cardTotal = 0, creditTotal = 0;
    let totalExpenses = 0, totalReceivable = 0, totalPayable = 0, totalOrders = 0, lowStockCount = 0;
    const recentSales = [];

    for (const s of filtered) {
      const db = s.payload || {};
      const sales = (db.sales || []).filter(x => x.status !== 'Returned');
      totalOrders += sales.length;
      for (const inv of sales) {
        const amt = Number(inv.total || 0);
        totalSales += amt;
        if (new Date(inv.date).toDateString() === todayStr) todaySales += amt;
        if (inv.paymentMethod === 'Cash') cashTotal += amt;
        else if (inv.paymentMethod === 'Card / KNET') cardTotal += amt;
        else creditTotal += amt;
        recentSales.push({ ...inv, shopName: s.storeName });
      }
      for (const exp of (db.expenses || [])) {
        totalExpenses += Number(exp.amount || 0);
      }
      for (const c of (db.customers || [])) totalReceivable += Number(c.balance || 0);
      for (const sup of (db.suppliers || [])) totalPayable += Number(sup.balance || 0);
      for (const p of (db.products || [])) if (Number(p.stock || 0) < 10) lowStockCount++;
    }

    recentSales.sort((a, b) => new Date(b.date) - new Date(a.date));

    res.json({
      ok: true,
      storage: pool ? 'postgresql' : 'json-file',
      shops: shops.map(s => ({ shopId: s.shopId, storeName: s.storeName, updatedAt: s.updatedAt })),
      metrics: {
        totalSales: Number(totalSales.toFixed(3)),
        todaySales: Number(todaySales.toFixed(3)),
        totalOrders,
        cashTotal: Number(cashTotal.toFixed(3)),
        cardTotal: Number(cardTotal.toFixed(3)),
        creditTotal: Number(creditTotal.toFixed(3)),
        totalExpenses: Number(totalExpenses.toFixed(3)),
        totalReceivable: Number(totalReceivable.toFixed(3)),
        totalPayable: Number(totalPayable.toFixed(3)),
        lowStockCount
      },
      recentSales: recentSales.slice(0, 25)
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// 5. Full Export (For easy migration to another server)
app.get('/api/owner/export', requireOwner, async (req, res) => {
  try {
    const shops = await getAllShops();
    res.setHeader('Content-Disposition', `attachment; filename="postracker_server_backup_${new Date().toISOString().slice(0,10)}.json"`);
    res.json({ exportedAt: new Date().toISOString(), shops });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// 6. Full Import (Restore on a new server)
app.post('/api/owner/import', requireOwner, async (req, res) => {
  try {
    const { shops } = req.body || {};
    if (!Array.isArray(shops)) return res.status(400).json({ ok: false, error: 'Invalid backup format' });
    for (const s of shops) {
      if (s.shopId && s.payload) await saveShop(s.shopId, s.storeName || s.shopId, s.payload);
    }
    res.json({ ok: true, imported: shops.length });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

initStorage().then(() => {
  app.listen(PORT, () => console.log(`POS Tracker Server running on port ${PORT}`));
}).catch(err => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
