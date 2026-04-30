const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── CONFIG ──────────────────────────────────────────────
const CONFIG = {
    paddleToken: process.env.PADDLE_TOKEN,
    paddlePriceId: process.env.PADDLE_PRICE_ID,
    paddleWebhookSecret: process.env.PADDLE_WEBHOOK_SECRET,
    downloadSecret: process.env.DOWNLOAD_SECRET || 'nsfamily2026prod',
    pdfFileName: 'AI-Income-Guide-NS-Family.pdf',
};

// ─── HELPERS ─────────────────────────────────────────────

function hmacSHA256(data, key) {
    return crypto.createHmac('sha256', key).update(data).digest('hex');
}

// Generate a signed download token (valid for 24 hours)
function createDownloadToken(txId) {
    const expires = Date.now() + 24 * 60 * 60 * 1000;
    const payload = `${txId}:${expires}`;
    const sig = hmacSHA256(payload, CONFIG.downloadSecret);
    return Buffer.from(`${payload}:${sig}`).toString('base64url');
}

function verifyDownloadToken(token) {
    try {
        const decoded = Buffer.from(token, 'base64url').toString();
        const parts = decoded.split(':');
        if (parts.length !== 3) return null;
        const [txId, expires, sig] = parts;
        if (Date.now() > parseInt(expires)) return null;
        const expected = hmacSHA256(`${txId}:${expires}`, CONFIG.downloadSecret);
        if (sig !== expected) return null;
        return txId;
    } catch {
        return null;
    }
}

// Verify Paddle webhook signature
function verifyPaddleSignature(rawBody, signature, secret) {
    if (!signature) return false;
    // Paddle sends: ts=TIMESTAMP;h1=HASH
    const parts = {};
    signature.split(';').forEach(part => {
        const [key, val] = part.split('=');
        parts[key] = val;
    });
    if (!parts.ts || !parts.h1) return false;
    const payload = `${parts.ts}:${rawBody}`;
    const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');
    return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts.h1));
}

// ─── ROUTES ──────────────────────────────────────────────

// Public config for Paddle frontend (token + priceId are safe to expose)
app.get('/api/config', (req, res) => {
    res.json({
        token: CONFIG.paddleToken,
        priceId: CONFIG.paddlePriceId,
    });
});

// Paddle webhook — receives payment notifications
app.post('/api/webhook', express.raw({ type: 'application/json' }), (req, res) => {
    const rawBody = typeof req.body === 'string' ? req.body : req.body.toString();
    const signature = req.headers['paddle-signature'];

    // Verify signature in production
    if (CONFIG.paddleWebhookSecret !== 'pdl_ntfset_01234567890abcdefghijk') {
        if (!verifyPaddleSignature(rawBody, signature, CONFIG.paddleWebhookSecret)) {
            console.error('[Paddle] Invalid webhook signature');
            return res.status(401).json({ error: 'Invalid signature' });
        }
    }

    const event = JSON.parse(rawBody);
    console.log(`[Paddle Webhook] ${event.event_type}`, event.data?.id);

    // Paddle sends various events — we care about completed transactions
    if (event.event_type === 'transaction.completed') {
        const txId = event.data.id;
        const customerEmail = event.data.customer?.email;
        console.log(`[PAID] Transaction ${txId} — ${customerEmail}`);
        // In production: send email with download link, store in DB, etc.
    }

    res.json({ received: true });
});

// Generate download link — called from thank-you page
// Paddle redirects to /thank-you after successful payment
// The checkout was completed client-side, so we trust the redirect
app.get('/api/verify-payment', (req, res) => {
    const { source } = req.query;
    if (source !== 'paddle') {
        return res.status(400).json({ error: 'Invalid source' });
    }

    // Generate a signed download token
    const token = createDownloadToken('paddle_' + Date.now());
    res.json({ status: 'paid', downloadUrl: `/api/download?token=${token}` });
});

// Secure download — only with valid signed token
app.get('/api/download', (req, res) => {
    const { token } = req.query;
    if (!token) return res.status(403).json({ error: 'Missing token' });

    const txId = verifyDownloadToken(token);
    if (!txId) return res.status(403).json({ error: 'Invalid or expired download link' });

    const filePath = path.join(__dirname, 'files', CONFIG.pdfFileName);
    if (!fs.existsSync(filePath)) {
        return res.status(404).json({ error: 'File not found' });
    }

    res.download(filePath, CONFIG.pdfFileName);
});

// ─── PAGES ───────────────────────────────────────────────

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/thank-you', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'thank-you.html'));
});

app.get('/policy', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'policy.html'));
});

app.get('/service', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'service.html'));
});

app.get('/refund', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'refund.html'));
});

// ─── START ───────────────────────────────────────────────
if (process.env.NODE_ENV !== 'production' || !process.env.VERCEL) {
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
        console.log(`\n  NS Family AI Income Guide`);
        console.log(`  http://localhost:${PORT}`);
        console.log(`  Paddle Webhook: http://localhost:${PORT}/api/webhook\n`);
    });
}

module.exports = app;
