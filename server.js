/**
 * Circle Hop — Express backend proxy + static frontend server
 * Handles RSA-OAEP encryption of entity secret for every request.
 */

const express = require('express');
const crypto  = require('crypto');
const path    = require('path');

const app  = express();
const PORT = 3000;
const CIRCLE_BASE = 'https://api.circle.com/v1/w3s';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Fetch Circle's RSA public key
async function getCirclePublicKey(apiKey) {
  const res = await fetch(`${CIRCLE_BASE}/config/entity/publicKey`, {
    headers: { 'Authorization': `Bearer ${apiKey}` },
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data?.message || 'Failed to fetch Circle public key');
  return data?.data?.publicKey;
}

// Encrypt entity secret with Circle's RSA public key (fresh every request)
async function encryptEntitySecret(entitySecretHex, publicKeyPem) {
  const entitySecretBuffer = Buffer.from(entitySecretHex, 'hex');
  const encrypted = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    entitySecretBuffer
  );
  return encrypted.toString('base64');
}

// Generic Circle API request
async function circleRequest(method, endpoint, apiKey, body) {
  const url  = `${CIRCLE_BASE}${endpoint}`;
  const opts = {
    method,
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${apiKey}`,
    },
  };
  if (body) opts.body = JSON.stringify(body);
  const res  = await fetch(url, opts);
  const json = await res.json();
  return { status: res.status, json };
}

// Build body with freshly encrypted ciphertext
async function withCiphertext(apiKey, entitySecret, extraBody = {}) {
  const publicKey  = await getCirclePublicKey(apiKey);
  const ciphertext = await encryptEntitySecret(entitySecret, publicKey);
  return { ...extraBody, entitySecretCiphertext: ciphertext };
}

// Create Wallet Set
app.post('/api/walletSets', async (req, res) => {
  const { apiKey, entitySecret, ...rest } = req.body;
  try {
    const body = await withCiphertext(apiKey, entitySecret, rest);
    const { status, json } = await circleRequest('POST', '/developer/walletSets', apiKey, body);
    res.status(status).json(json);
  } catch (e) {
    console.error('walletSets error:', e.message);
    res.status(500).json({ error: e.message });
  }
});

// Create Wallets
app.post('/api/wallets', async (req, res) => {
  const { apiKey, entitySecret, ...rest } = req.body;
  try {
    const body = await withCiphertext(apiKey, entitySecret, rest);
    const { status, json } = await circleRequest('POST', '/developer/wallets', apiKey, body);
    res.status(status).json(json);
  } catch (e) {
    console.error('wallets error:', e.message);
    res.status(500).json({ error: e.message });
  }
});

// Get Wallet Balances
app.get('/api/wallets/:walletId/balances', async (req, res) => {
  const { apiKey } = req.query;
  try {
    const { status, json } = await circleRequest('GET', `/wallets/${req.params.walletId}/balances`, apiKey);
    res.status(status).json(json);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Create Transfer
app.post('/api/transfer', async (req, res) => {
  const { apiKey, entitySecret, ...rest } = req.body;
  try {
    const body = await withCiphertext(apiKey, entitySecret, rest);
    const { status, json } = await circleRequest('POST', '/developer/transactions/transfer', apiKey, body);
    res.status(status).json(json);
  } catch (e) {
    console.error('transfer error:', e.message);
    res.status(500).json({ error: e.message });
  }
});

// Get Transaction status
app.get('/api/transactions/:txId', async (req, res) => {
  const { apiKey } = req.query;
  try {
    const { status, json } = await circleRequest('GET', `/transactions/${req.params.txId}`, apiKey);
    res.status(status).json(json);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Health check
app.get('/api/health', (req, res) => res.json({ ok: true }));

app.listen(PORT, () => {
  console.log(`\n🟢 Circle Hop running at http://localhost:${PORT}\n`);
});
