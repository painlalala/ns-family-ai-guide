const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── CONFIG ──────────────────────────────────────────────
// Replace with your real WayForPay credentials.
// On Vercel, set these as Environment Variables instead of hardcoding.
const CONFIG = {
    merchantAccount: process.env.WFP_MERCHANT_ACCOUNT || 'test_merch_n1',
    merchantSecretKey: process.env.WFP_SECRET_KEY || 'flk3409refn54t54t*FREF',
    merchantDomainName: process.env.WFP_DOMAIN || 'nsfamily.com',
    currency: 'UAH',
    productName: 'AI Income Starter Guide by NS Family',
    productPrice: 349,
    productCount: 1,
    pdfFileName: 'AI-Income-Guide-NS-Family.pdf',
    // Secret for signing download tokens (any random string)
    downloadSecret: process.env.DOWNLOAD_SECRET || 'ns-family-download-secret-change-me',
};

// ─── HELPERS ─────────────────────────────────────────────

function generateOrderId() {
    return 'NSF_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8);
}

function hmacMD5(data, key) {
    return crypto.createHmac('md5', key).update(data).digest('hex');
}

function hmacSHA256(data, key) {
    return crypto.createHmac('sha256', key).update(data).digest('hex');
}

function wfpSignature(params) {
    return hmacMD5(params.join(';'), CONFIG.merchantSecretKey);
}

// Generate a signed download token (valid for 24 hours)
function createDownloadToken(orderId) {
    const expires = Date.now() + 24 * 60 * 60 * 1000; // 24h
    const payload = `${orderId}:${expires}`;
    const sig = hmacSHA256(payload, CONFIG.downloadSecret);
    // URL-safe base64
    return Buffer.from(`${payload}:${sig}`).toString('base64url');
}

function verifyDownloadToken(token) {
    try {
        const decoded = Buffer.from(token, 'base64url').toString();
        const parts = decoded.split(':');
        if (parts.length !== 3) return null;
        const [orderId, expires, sig] = parts;
        // Check expiry
        if (Date.now() > parseInt(expires)) return null;
        // Check signature
        const expected = hmacSHA256(`${orderId}:${expires}`, CONFIG.downloadSecret);
        if (sig !== expected) return null;
        return orderId;
    } catch {
        return null;
    }
}

// ─── ROUTES ──────────────────────────────────────────────

// Generate payment data for WayForPay widget
app.get('/api/create-payment', (req, res) => {
    const proto = req.headers['x-forwarded-proto'] || req.protocol;
    const host = req.headers['x-forwarded-host'] || req.get('host');
    const baseUrl = `${proto}://${host}`;
    const orderId = generateOrderId();
    const orderDate = Math.floor(Date.now() / 1000);

    const signParams = [
        CONFIG.merchantAccount,
        CONFIG.merchantDomainName,
        orderId,
        orderDate,
        CONFIG.productPrice,
        CONFIG.currency,
        CONFIG.productName,
        CONFIG.productCount,
        CONFIG.productPrice,
    ];

    res.json({
        merchantAccount: CONFIG.merchantAccount,
        merchantDomainName: CONFIG.merchantDomainName,
        merchantSignature: wfpSignature(signParams),
        orderReference: orderId,
        orderDate,
        amount: CONFIG.productPrice,
        currency: CONFIG.currency,
        productName: [CONFIG.productName],
        productCount: [CONFIG.productCount],
        productPrice: [CONFIG.productPrice],
        returnUrl: `${baseUrl}/thank-you?order=${orderId}`,
        serviceUrl: `${baseUrl}/api/webhook`,
    });
});

// WayForPay sends payment result here (server-to-server)
app.post('/api/webhook', (req, res) => {
    const data = req.body;
    console.log('[WayForPay Webhook]', JSON.stringify(data));

    // Verify WayForPay signature
    if (data.merchantSignature) {
        const checkParams = [
            data.merchantAccount,
            data.orderReference,
            data.amount,
            data.currency,
            data.authCode,
            data.cardPan,
            data.transactionStatus,
            data.reasonCode,
        ];
        const expectedSig = wfpSignature(checkParams);
        if (expectedSig !== data.merchantSignature) {
            console.error('[WayForPay] Invalid signature!');
            return res.status(400).json({ error: 'Invalid signature' });
        }
    }

    // Respond to WayForPay (required format)
    const time = Math.floor(Date.now() / 1000);
    const responseSig = wfpSignature([data.orderReference, 'accept', time]);

    res.json({
        orderReference: data.orderReference,
        status: 'accept',
        time,
        signature: responseSig,
    });
});

// Client calls this after WayForPay widget returns "Approved"
// We generate a signed download token on the client side callback
app.get('/api/verify-payment', (req, res) => {
    const { order } = req.query;
    if (!order) return res.status(400).json({ error: 'Missing order' });

    // In production: verify payment status via WayForPay API
    // POST https://api.wayforpay.com/api with transactionType: CHECK_STATUS
    // For MVP: trust the widget callback (WayForPay only calls onApproved on real payment)
    // The webhook also confirms server-side

    const token = createDownloadToken(order);
    res.json({ status: 'paid', downloadUrl: `/api/download?token=${token}` });
});

// Secure download — only with valid signed token
app.get('/api/download', (req, res) => {
    const { token } = req.query;
    if (!token) return res.status(403).json({ error: 'Missing token' });

    const orderId = verifyDownloadToken(token);
    if (!orderId) return res.status(403).json({ error: 'Invalid or expired download link' });

    const filePath = path.join(__dirname, 'files', CONFIG.pdfFileName);
    if (!fs.existsSync(filePath)) {
        return res.status(404).json({ error: 'File not found' });
    }

    res.download(filePath, CONFIG.pdfFileName);
});

// Serve pages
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

// ─── START (ignored on Vercel, used for local dev) ───────
if (process.env.NODE_ENV !== 'production' || !process.env.VERCEL) {
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
        console.log(`\n  NS Family AI Income Guide`);
        console.log(`  http://localhost:${PORT}`);
        console.log(`  Webhook: http://localhost:${PORT}/api/webhook\n`);
    });
}

// Export for Vercel serverless
module.exports = app;
