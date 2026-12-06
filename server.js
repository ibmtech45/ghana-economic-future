require('dns').setDefaultResultOrder('ipv4first');
require('dotenv').config();
const path = require('path');
const express = require('express');
const { createClient } = require('@supabase/supabase-js');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');

const app = express();
const port = process.env.PORT || 3000;
const SITE_URL = (process.env.SITE_URL || 'https://ghanaeconomicfuture.com').replace(/\/$/, '');
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '').trim();
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 20) {
  throw new Error('Set ADMIN_PASSWORD to a unique value of at least 20 characters before starting the server.');
}

// Start CSP in report-only mode. This records violations without blocking page resources.
const CSP_REPORT_ONLY = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'self'",
  "form-action 'self'",
  "script-src 'self' https://www.googletagmanager.com https://cdn.onesignal.com",
  "script-src-attr 'none'",
  "style-src 'self'",
  "style-src-attr 'none'",
  "img-src 'self' data: blob: https:",
  "font-src 'self' data: https://fonts.gstatic.com",
  "connect-src 'self' https://www.googletagmanager.com https://www.google-analytics.com https://api.onesignal.com https://onesignal.com https://*.onesignal.com https://open.er-api.com https://api.worldbank.org https://api.paystack.co https://generativelanguage.googleapis.com",
  "worker-src 'self' blob: https://cdn.onesignal.com",
  "manifest-src 'self'",
  "frame-src 'self' https://checkout.paystack.com",
  "report-uri /api/csp-report"
].join('; ');

// Render terminates TLS at its proxy; trust only the first proxy hop.
app.set('trust proxy', 1);
app.use(express.json({ limit: '5mb', strict: true }));

// Security Headers (blocks clickjacking, MIME sniffing & hides server signature)
app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy-Report-Only', CSP_REPORT_ONLY);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.removeHeader('X-Powered-By');
  next();
});

// Brute-force protection for Admin actions (25 attempts per 15 mins per IP)
const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { success: false, message: 'Too many admin attempts. Please wait 15 minutes.' }
});

function adminAuth(req, res, next) {
  const candidate = req.body?.password || req.get('x-admin-password') || '';
  if (!verifyAdminPassword(candidate)) {
    logSecurityEvent('FAILED_ADMIN_AUTH', req, req.path);
    return res.status(401).json({ success: false, message: 'Incorrect admin password.' });
  }
  next();
}

const publicApiLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 30,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' }
});

const cspReportLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 30,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: 'Too many CSP reports.'
});

app.post(
  '/api/csp-report',
  cspReportLimiter,
  express.json({ type: ['application/csp-report', 'application/reports+json'], limit: '10kb', strict: false }),
  (req, res) => {
    const entries = Array.isArray(req.body) ? req.body.slice(0, 5) : [req.body];
    for (const entry of entries) {
      const report = entry?.['csp-report'] || entry?.body || entry;
      if (!report || typeof report !== 'object' || Array.isArray(report)) continue;

      const clean = (value, maxLength = 160) =>
        typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, maxLength) : '';
      const directive = clean(report['effective-directive'] || report.effectiveDirective || report['violated-directive']);
      const rawBlocked = clean(report['blocked-uri'] || report.blockedURL || report.blockedURI, 2048);
      let blocked = rawBlocked;
      try {
        const parsed = new URL(rawBlocked);
        blocked = `${parsed.origin}${parsed.pathname}`;
      } catch {
        blocked = rawBlocked.split(/[?#]/, 1)[0].slice(0, 160);
      }
      const rawDocument = clean(report['document-uri'] || report.documentURL, 2048);
      let page = 'unknown';
      try {
        const parsed = new URL(rawDocument);
        page = `${parsed.origin}${parsed.pathname}`;
      } catch {}

      if (directive || blocked) {
        console.warn(`[CSP REPORT] directive=${directive || 'unknown'} blocked=${blocked || 'unknown'} page=${page}`);
      }
    }
    res.status(204).end();
  }
);

// Config & Credentials
const PAYSTACK_SECRET = (process.env.PAYSTACK_SECRET_KEY || '').trim();
const GEMINI_KEY = (process.env.GEMINI_API_KEY || '').trim();
// ADMIN_PASSWORD is validated before routes are registered.
const INDEXNOW_KEY = 'gef2026indexnow8841';

const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim();
// Privileged client: keep this key only in Render and use it only for trusted server writes/admin actions.
const SUPABASE_SECRET_KEY = (process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_KEY || '').trim();
// Public-role client: queries made with this key are subject to Postgres grants and RLS policies.
const SUPABASE_PUBLISHABLE_KEY = (
  process.env.SUPABASE_PUBLISHABLE_KEY || process.env.SUPABASE_ANON_KEY || ''
).trim();

const supabaseAdmin = SUPABASE_URL && SUPABASE_SECRET_KEY
  ? createClient(SUPABASE_URL, SUPABASE_SECRET_KEY)
  : null;
// Keep existing production reads working until the public key and read-only policies are configured.
const supabasePublic = SUPABASE_URL && SUPABASE_PUBLISHABLE_KEY
  ? createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY)
  : supabaseAdmin;

if (supabaseAdmin && !SUPABASE_PUBLISHABLE_KEY) {
  console.warn('SUPABASE_PUBLISHABLE_KEY is not set; public reads temporarily use the privileged server client.');
}

// Timing-safe password check + Security Log helper
function verifyAdminPassword(input) {
  if (!input || !ADMIN_PASSWORD) return false;
  const a = Buffer.from(String(input).trim());
  const b = Buffer.from(String(ADMIN_PASSWORD).trim());
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function logSecurityEvent(event, req, details = '') {
  const ip = req.ip || 'unknown';
  console.log(`[SECURITY ${new Date().toISOString()}] ${event} | IP: ${ip}${details ? ' | ' + details : ''}`);
}

// Never serve server code, package files or node_modules to the public
app.use((req, res, next) => {
  if (/^\/(server\.js|import\.js|package(-lock)?\.json|node_modules)(\/|$)/i.test(req.path)) {
    return res.status(404).send('Not found');
  }
  next();
});

app.use(express.static(__dirname, {
  dotfiles: 'deny', // blocks .env, .gitignore and any other dotfile
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('ai-robot.png')) {
      res.setHeader('Content-Type', 'image/webp');
    }
  }
}));

// Serve index.html as the main homepage
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// IndexNow Verification Key
app.get(`/${INDEXNOW_KEY}.txt`, (req, res) => {
  res.type('text/plain').send(INDEXNOW_KEY);
});

// Dynamic Sitemap for Google Search Console
app.get('/sitemap.xml', async (req, res) => {
  const siteUrl = SITE_URL;
  let urls = [
    `  <url><loc>${siteUrl}/</loc><changefreq>daily</changefreq><priority>1.0</priority></url>`
  ];

  if (supabasePublic) {
    try {
      const { data } = await supabasePublic
        .from('articles')
        .select('id, created_at')
        .order('created_at', { ascending: false });

      if (data) {
        for (const a of data) {
          const lastmod = a.created_at ? new Date(a.created_at).toISOString().split('T')[0] : '';
          urls.push(
            `  <url><loc>${siteUrl}/article/${a.id}</loc>${lastmod ? `<lastmod>${lastmod}</lastmod>` : ''}<changefreq>weekly</changefreq><priority>0.8</priority></url>`
          );
        }
      }
    } catch (err) {
      console.error('❌ Sitemap error:', err.message);
    }
  }

  res.header('Content-Type', 'application/xml');
  res.send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join('\n')}\n</urlset>`);
});

// ================= ARTICLES API (SUPABASE) =================

// Get all published articles
app.get('/api/articles', async (req, res) => {
  if (!supabasePublic) {
    return res.status(500).json({ error: 'Supabase credentials are missing in environment variables.' });
  }

  try {
    const { data, error } = await supabasePublic
      .from('articles')
      // Limit public responses to fields used by the site.
      .select('id, title, category, summary, content, image, date, created_at')
      .order('created_at', { ascending: false });

    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    console.error('❌ Error fetching articles from Supabase:', err.message);
    res.status(500).json({ error: 'Could not load articles.' });
  }
});

// ================= SECURE MEDIA GALLERY API =================
const ALLOWED_IMAGE_REGEX = /^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=]+$/;

// Public: Fetch all gallery photos
app.get('/api/gallery', async (req, res) => {
  if (!supabasePublic) return res.status(500).json({ error: 'Database not connected.' });
  try {
    const { data, error } = await supabasePublic
      .from('gallery')
      .select('id, title, credit, image, created_at')
      .order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    console.error('Error fetching gallery:', err.message);
    res.status(500).json({ error: 'Could not load gallery.' });
  }
});

// Admin Only: Secure Photo Upload
app.post('/api/gallery', adminLimiter, adminAuth, async (req, res) => {
  if (!supabaseAdmin) return res.status(500).json({ success: false, message: 'Database not connected.' });

  const { title, credit, image } = req.body || {};
  if (typeof title !== 'string' || typeof image !== 'string' || (credit != null && typeof credit !== 'string')) {
    return res.status(400).json({ success: false, message: 'Caption, credit, and image must be text.' });
  }
  if (title.length > 140 || String(credit || '').length > 100) {
    return res.status(400).json({ success: false, message: 'Caption or credit is too long.' });
  }

  if (!title.trim() || !image) {
    return res.status(400).json({ success: false, message: 'Photo caption and image file are required.' });
  }
  if (!ALLOWED_IMAGE_REGEX.test(image)) {
    logSecurityEvent('BLOCKED_INVALID_FILE_UPLOAD', req, `Title: ${title}`);
    return res.status(400).json({ success: false, message: 'Only JPG, PNG, and WEBP images are allowed.' });
  }
  if (image.length > 4 * 1024 * 1024) {
    return res.status(413).json({ success: false, message: 'Image is too large. Please keep it under 3MB.' });
  }

  try {
    const { data, error } = await supabaseAdmin
      .from('gallery')
      .insert([{
        title: title.trim().slice(0, 140),
        credit: (credit || 'Public Record').trim().slice(0, 100),
        image
      }])
      .select();

    if (error) throw error;
    logSecurityEvent('GALLERY_PHOTO_UPLOADED', req, `Title: ${title.trim()}`);
    res.json({ success: true, photo: data[0] });
  } catch (err) {
    console.error('Gallery upload error:', err.message);
    res.status(500).json({ success: false, message: 'Failed to save photo.' });
  }
});

// Admin Only: Delete Photo
app.delete('/api/gallery/:id', adminLimiter, adminAuth, async (req, res) => {
  if (!supabaseAdmin) return res.status(500).json({ success: false, message: 'Database not connected.' });

  const { password } = req.body || {};

  try {
    const { error } = await supabaseAdmin.from('gallery').delete().eq('id', req.params.id);
    if (error) throw error;
    logSecurityEvent('GALLERY_PHOTO_DELETED', req, `ID: ${req.params.id}`);
    res.json({ success: true });
  } catch (err) {
    console.error('Gallery delete error:', err.message);
    res.status(500).json({ success: false, message: 'Failed to delete photo.' });
  }
});

// Publish a new article (Admin Password Protected)
app.post('/api/articles', adminLimiter, adminAuth, async (req, res) => {
  if (!supabaseAdmin) {
    return res.status(500).json({ success: false, message: 'Supabase credentials are missing in environment variables.' });
  }

  const { title, category, summary, content, image } = req.body || {};
  if (![title, category || '', summary || '', content].every(v => typeof v === 'string')) {
    return res.status(400).json({ success: false, message: 'Article fields must be text.' });
  }
  if (title.length > 180 || content.length > 50000 || summary.length > 1000 || category.length > 80) {
    return res.status(400).json({ success: false, message: 'One or more article fields are too long.' });
  }
  if (image && typeof image !== 'string') {
    return res.status(400).json({ success: false, message: 'Image must be a URL or image data.' });
  }
  if (image && !(ALLOWED_IMAGE_REGEX.test(image) || /^https:\/\/[^\s]+$/i.test(image) || /^[A-Za-z0-9_./-]+$/.test(image))) {
    return res.status(400).json({ success: false, message: 'Use a valid image data URL, HTTPS URL, or local image path.' });
  }

  if (!title.trim() || !content.trim()) {
    return res.status(400).json({ success: false, message: 'Title and article content are required.' });
  }

  const newArticle = {
    title: title.trim(),
    category: (category || 'Economic Policy').trim(),
    summary: (summary || content.slice(0, 140) + '...').trim(),
    content: content.trim(),
    image: (image || 'portrait.jpg').trim(),
    date: new Date().toLocaleDateString('en-GB', {
      day: 'numeric',
      month: 'short',
      year: 'numeric'
    })
  };

  try {
    const { data, error } = await supabaseAdmin
      .from('articles')
      .insert([newArticle])
      .select()
      .single();

    if (error) throw error;

    // Auto-sync article photo (uploaded file OR https URL) to Media Gallery
    const cleanImg = (image || '').trim();
    const isUploadedImg = ALLOWED_IMAGE_REGEX.test(cleanImg);
    const isImageUrl = /^https?:\/\/.+/i.test(cleanImg);

    if (isUploadedImg || isImageUrl) {
      const { error: galErr } = await supabaseAdmin.from('gallery').insert([{
        title: newArticle.title.slice(0, 140),
        credit: newArticle.category || 'Public Record',
        image: cleanImg
      }]);
      if (galErr) {
        console.error('❌ Gallery auto-sync error:', galErr.message);
      } else {
        console.log('✅ Article photo auto-synced to Gallery!');
      }
    } else {
      console.log('ℹ️ Gallery auto-sync skipped (no valid photo attached).');
    }

    // Auto-ping IndexNow (Bing, Yandex & AI Search)
    fetch('https://api.indexnow.org/indexnow', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify({
        host: 'ghanaeconomicfuture.com',
        key: INDEXNOW_KEY,
        keyLocation: `https://ghanaeconomicfuture.com/${INDEXNOW_KEY}.txt`,
        urlList: [
          'https://ghanaeconomicfuture.com/',
          `https://ghanaeconomicfuture.com/article/${data.id}`,
          'https://ghanaeconomicfuture.com/sitemap.xml'
        ]
      })
    })
      .then(r => console.log(`🔔 IndexNow ping status: ${r.status}`))
      .catch(e => console.error('❌ IndexNow ping failed:', e.message));

    // Auto-broadcast Web Push Notification via OneSignal
    if (process.env.ONESIGNAL_APP_ID && process.env.ONESIGNAL_API_KEY) {
      fetch('https://api.onesignal.com/notifications', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Authorization': `Key ${process.env.ONESIGNAL_API_KEY}`
        },
        body: JSON.stringify({
          app_id: process.env.ONESIGNAL_APP_ID,
          target_channel: 'push',
          included_segments: ['Total Subscriptions'],
          headings: { en: newArticle.title.slice(0, 80) },
          contents: { en: (newArticle.summary || 'New report published on Ghana Economic Future.').slice(0, 140) },
          url: `https://ghanaeconomicfuture.com/article/${data.id}`
        })
      })
        .then(r => console.log(`📣 OneSignal push status: ${r.status}`))
        .catch(e => console.error('❌ OneSignal push failed:', e.message));
    }

    // Auto-post new article to Telegram Channel
    if (process.env.TELEGRAM_BOT_TOKEN && process.env.TELEGRAM_CHAT_ID) {
      const tgText = `📰 *${newArticle.title}*\n\n${newArticle.summary || ''}\n\n🔗 Read more: https://ghanaeconomicfuture.com/article/${data.id}`;
      fetch(`https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: process.env.TELEGRAM_CHAT_ID,
          text: tgText,
          parse_mode: 'Markdown'
        })
      })
        .then(r => console.log(`✈️ Telegram post status: ${r.status}`))
        .catch(e => console.error('❌ Telegram post failed:', e.message));
    }

    console.log(`📰 NEW ARTICLE PUBLISHED TO SUPABASE: ${data.title}`);
    res.json({ success: true, article: data });
  } catch (err) {
    console.error('❌ Error saving article to Supabase:', err.message);
    res.status(500).json({ success: false, message: 'Could not save article to database.' });
  }
});

// Delete an article (Admin Password Protected)
app.delete('/api/articles/:id', adminLimiter, adminAuth, async (req, res) => {
  if (!supabaseAdmin) {
    return res.status(500).json({ success: false, message: 'Supabase credentials are missing in environment variables.' });
  }


  try {
    const { data, error } = await supabaseAdmin
      .from('articles')
      .delete()
      .eq('id', req.params.id)
      .select();

    if (error) throw error;
    if (!data || data.length === 0) {
      return res.status(404).json({ success: false, message: 'Article not found.' });
    }

    console.log(`🗑️ ARTICLE DELETED FROM SUPABASE: ${req.params.id}`);
    res.json({ success: true, message: 'Article deleted.' });
  } catch (err) {
    console.error('❌ Error deleting article from Supabase:', err.message);
    res.status(500).json({ success: false, message: 'Could not delete article.' });
  }
});

// ================= ARTICLE SHARE PAGES (Facebook / WhatsApp thumbnails) =================

const escapeHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));

// Serves an uploaded (base64) article image as a real image file with accurate Content-Type
app.get('/article-image/:id', async (req, res) => {
  if (!supabasePublic) return res.status(404).end();

  const { data } = await supabasePublic
    .from('articles')
    .select('image')
    .eq('id', req.params.id)
    .single();

  const m = data && data.image && data.image.match(/^data:(image\/[\w.+-]+);base64,(.+)$/);
  if (!m) return res.status(404).end();

  const buf = Buffer.from(m[2], 'base64');

  // Detect real image format from bytes so social crawlers never reject a mismatched header
  let mime = m[1];
  if (buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') {
    mime = 'image/webp';
  } else if (buf[0] === 0x89 && buf[1] === 0x50) {
    mime = 'image/png';
  } else if (buf[0] === 0xFF && buf[1] === 0xD8) {
    mime = 'image/jpeg';
  }

  res.set('Content-Type', mime);
  res.set('Content-Length', buf.length);
  res.set('Cache-Control', 'public, max-age=86400');
  res.send(buf);
});

// Each article gets its own link with its own preview tags
app.get('/article/:id', async (req, res) => {
  if (!supabasePublic) return res.redirect('/');

  const { data: a } = await supabasePublic
    .from('articles')
    .select('id, title, summary, image')
    .eq('id', req.params.id)
    .single();

  if (!a) return res.redirect('/');

  const siteUrl = SITE_URL;
  let image = a.image || 'portrait.jpg';
  if (image.startsWith('data:')) image = `${siteUrl}/article-image/${a.id}`;
  else if (!/^https?:\/\//i.test(image)) image = `${siteUrl}/${image.replace(/^\//, '')}`;

  const title = escapeHtml(a.title);
  const desc = escapeHtml(a.summary || '');
  const img = escapeHtml(image);
  const shareUrl = `${siteUrl}/article/${a.id}`;
  const target = `/?article=${a.id}#articles`;

  res.set('Cache-Control', 'no-cache');
  res.send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>${title}</title>
<meta name="description" content="${desc}">
<meta property="og:type" content="article">
<meta property="og:site_name" content="Ghana's Economic Future">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${desc}">
<meta property="og:url" content="${shareUrl}">
<meta property="og:image" content="${img}">
<meta property="og:image:secure_url" content="${img}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${title}">
<meta name="twitter:description" content="${desc}">
<meta name="twitter:image" content="${img}">
</head><body>
<p>Opening article… <a href="${target}">Continue</a></p>
<script>location.replace(${JSON.stringify(target)});</script>
</body></html>`);
});

// ================= COMMENTS API (SUPABASE) =================

const commentLimiter = rateLimit({
  windowMs: 10 * 60 * 1000, // 10 minutes
  limit: 5,                 // 5 comments per IP per window
  message: { error: 'Too many comments. Please try again later.' }
});

// Load comments for one article
app.get('/api/comments/:articleId', async (req, res) => {
  if (!supabasePublic) return res.status(500).json({ error: 'Database not configured' });

  const { data, error } = await supabasePublic
    .from('comments')
    .select('id, author_name, comment_text, created_at')
    .eq('article_id', req.params.articleId)
    .order('created_at', { ascending: false })
    .limit(100);

  if (error) {
    console.error('❌ Error loading comments:', error.message);
    return res.status(500).json({ error: 'Could not load comments' });
  }
  res.json(data);
});

// Post a comment
app.post('/api/comments', commentLimiter, async (req, res) => {
  if (!supabaseAdmin) return res.status(500).json({ error: 'Database not configured' });

  const { article_id, author_name, comment_text, website } = req.body || {};

  // Honeypot: real users never fill this hidden field, bots do
  if (website) return res.json({ ok: true });

  if ([article_id, author_name, comment_text].some(value => typeof value !== 'string')) {
    return res.status(400).json({ error: 'Name and comment must be text.' });
  }
  const name = author_name.trim();
  const text = comment_text.trim();
  const articleId = article_id.trim();

  if (!articleId || !name || !text) {
    return res.status(400).json({ error: 'Name and comment are required.' });
  }
  if (name.length > 50 || text.length > 1000 || articleId.length > 100) {
    return res.status(400).json({ error: 'Name or comment is too long.' });
  }

  const { error } = await supabaseAdmin
    .from('comments')
    .insert({ article_id: articleId, author_name: name, comment_text: text });

  if (error) {
    console.error('❌ Error saving comment:', error.message);
    return res.status(500).json({ error: 'Could not save comment' });
  }
  res.json({ ok: true });
});

// ================= EXISTING ROUTES =================

// 1. Quote / Partnership Request Route
app.post('/api/quote', publicApiLimiter, async (req, res) => {
  try {
    const { name, phone, service, details } = req.body || {};
    if (![name, phone, service, details].every(v => typeof v === 'string') ||
        name.length > 160 || phone.length > 160 || service.length > 160 || details.length > 4000) {
      return res.status(400).json({ error: 'Please check the submission fields and length.' });
    }
    if (!supabaseAdmin) return res.status(503).json({ error: 'Submission storage is unavailable.' });
    const { error } = await supabaseAdmin
      .from('submissions')
      .insert([{ name, phone, service, details }]);

    if (error) throw error;
    res.json({ success: true, message: 'Submission saved.' });
  } catch (err) {
    console.error('❌ Error saving submission:', err);
    res.status(500).json({ error: 'Failed to save submission.' });
  }
});

// Fetch Submissions (Admin Password Protected)
app.post('/api/submissions', adminLimiter, adminAuth, async (req, res) => {
  const { password } = req.body;
  try {
    const { data, error } = await supabaseAdmin
      .from('submissions')
      .select('*')
      .order('created_at', { ascending: false });

    if (error) throw error;
    res.json({ success: true, data: data || [] });
  } catch (err) {
    console.error('❌ Error fetching submissions:', err.message);
    res.status(500).json({ success: false, message: 'Could not load submissions.' });
  }
});

// Automated Ghana Economic Data (World Bank + Live Forex, cached 12 hours)
let economyCache = { data: null, updatedAt: 0 };

app.get('/api/economy', async (req, res) => {
  const TWELVE_HOURS = 12 * 60 * 60 * 1000;
  if (economyCache.data && Date.now() - economyCache.updatedAt < TWELVE_HOURS) {
    return res.json(economyCache.data);
  }

  const indicators = [
    { id: 'gdp_growth', code: 'NY.GDP.MKTP.KD.ZG', label: 'GDP Growth (Annual %)', unit: '%' },
    { id: 'inflation', code: 'FP.CPI.TOTL.ZG', label: 'Inflation, CPI (Annual %)', unit: '%' },
    { id: 'gdp_usd', code: 'NY.GDP.MKTP.CD', label: 'GDP (Current US$)', unit: 'USD' },
    { id: 'exports', code: 'NE.EXP.GNFS.ZS', label: 'Exports (% of GDP)', unit: '%' }
  ];

  try {
    const wbResults = [];
    for (const ind of indicators) {
      try {
        const r = await fetch(
          `https://api.worldbank.org/v2/country/GHA/indicator/${ind.code}?format=json&mrnev=6`
        );
        const json = await r.json();
        const series = (Array.isArray(json) && Array.isArray(json[1]) ? json[1] : [])
          .filter((row) => row.value !== null)
          .map((row) => ({ year: row.date, value: Number(row.value) }));

        wbResults.push({
          ...ind,
          latest: series[0] || null,
          history: series.slice(0, 6).reverse(),
          source: 'World Bank Open Data'
        });
      } catch (wbErr) {
        console.error(`⚠️ World Bank fetch failed for ${ind.code}:`, wbErr.message);
        wbResults.push({ ...ind, latest: null, history: [], source: 'World Bank Open Data' });
      }
    }

    let forex = null;
    try {
      const fxRes = await fetch('https://open.er-api.com/v6/latest/USD');
      const fxJson = await fxRes.json();
      if (fxJson && fxJson.rates && fxJson.rates.GHS) {
        const ghs = fxJson.rates.GHS;
        forex = {
          usd: Number(ghs.toFixed(2)),
          eur: Number((ghs / fxJson.rates.EUR).toFixed(2)),
          gbp: Number((ghs / fxJson.rates.GBP).toFixed(2)),
          updated: fxJson.time_last_update_utc || new Date().toUTCString(),
          source: 'Open Exchange Rates'
        };
      }
    } catch (fxErr) {
      console.error('⚠️ Forex fetch failed:', fxErr.message);
    }

    const payload = {
      indicators: wbResults,
      forex,
      fetchedAt: new Date().toISOString()
    };

    if (wbResults.filter((i) => i.latest !== null).length >= 2) {
      economyCache = { data: payload, updatedAt: Date.now() };
    }
    res.json(payload);
  } catch (err) {
    console.error('❌ Error fetching economic data:', err.message);
    res.status(500).json({ error: 'Could not load economic data.' });
  }
});

// 2. Initialize Paystack Payment
app.post('/api/paystack/initialize', publicApiLimiter, async (req, res) => {
  const { email, amount, item } = req.body;

  if (!PAYSTACK_SECRET) {
    return res.status(500).json({ status: false, message: 'Paystack key is missing in environment variables.' });
  }
  const numericAmount = Number(amount);
  if (typeof email !== 'string' || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      !Number.isFinite(numericAmount) || numericAmount < 1 || numericAmount > 50000) {
    return res.status(400).json({ status: false, message: 'Enter a valid email and an amount from 1 to 50,000 GHS.' });
  }

  try {
    const response = await fetch('https://api.paystack.co/transaction/initialize', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${PAYSTACK_SECRET}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        email,
        amount: Math.round(numericAmount * 100),
        callback_url: `${SITE_URL}/`,
        metadata: { item: typeof item === 'string' ? item.trim().slice(0, 120) : 'Ghana Economic Future Support' }
      })
    });

    const data = await response.json();
    if (data.status) {
      // Keep donor contact details out of application logs.
      console.log(`💳 PAYMENT STARTED: ${numericAmount} GHS`);
    }
    res.json(data);
  } catch (error) {
    console.error('❌ Paystack Init Error:', error);
    res.status(500).json({ status: false, message: 'Could not initialize payment.' });
  }
});

// 3. Verify Paystack Payment
app.get('/api/paystack/verify/:reference', publicApiLimiter, async (req, res) => {
  const { reference } = req.params;
  if (!/^[A-Za-z0-9._-]{1,100}$/.test(reference) || !PAYSTACK_SECRET) {
    return res.status(400).json({ verified: false, message: 'Invalid payment reference.' });
  }

  try {
    const response = await fetch(`https://api.paystack.co/transaction/verify/${reference}`, {
      headers: { Authorization: `Bearer ${PAYSTACK_SECRET}` }
    });

    const data = await response.json();

    if (data.status && data.data.status === 'success' && data.data.currency === 'GHS') {
      const paidAmount = data.data.amount / 100;
      console.log(`💰 PAYMENT VERIFIED: ${paidAmount} ${data.data.currency}`);

      return res.json({
        verified: true,
        amount: paidAmount,
        currency: data.data.currency,
        reference
      });
    }

    res.status(400).json({ verified: false, message: 'Payment was not successful.' });
  } catch (error) {
    console.error('❌ Paystack Verify Error:', error);
    res.status(500).json({ verified: false, message: 'Verification failed.' });
  }
});

// 4. AI Agent Route (Reads live Supabase articles + Forex + Guides visitors)
app.post('/api/chat', publicApiLimiter, async (req, res) => {
  const { message, history } = req.body || {};
  const currentMessage = typeof message === 'string' ? message.trim() : '';
  if (!currentMessage || currentMessage.length > 2000 || (history != null && !Array.isArray(history)) ||
      (Array.isArray(history) && history.length > 100)) {
    return res.status(400).json({ reply: 'Please send a message under 2,000 characters.' });
  }
  console.log('🤖 AI Agent request received');

  if (!GEMINI_KEY) {
    return res.status(500).json({ reply: 'AI key is missing in environment variables.' });
  }

  // Pull latest published articles from Supabase so the Agent knows your real content
  let articlesContext = 'No published articles loaded.';
  if (supabasePublic) {
    try {
      const { data: articles } = await supabasePublic
        .from('articles')
        .select('id, title, category, summary, date')
        .order('created_at', { ascending: false })
        .limit(15);

      if (articles && articles.length > 0) {
        articlesContext = articles
          .map(
            (a) =>
              `- "${a.title}" (${a.category || 'Policy'}, ${a.date || ''}): ${a.summary || ''} | Link: https://ghanaeconomicfuture.com/article/${a.id}`
          )
          .join('\n');
      }
    } catch (e) {
      console.error('Agent Supabase fetch error:', e.message);
    }
  }

  // Pull cached live forex rates if available
  const forexContext =
    typeof forexCache !== 'undefined' && forexCache && forexCache.data
      ? `Live cached forex data: ${JSON.stringify(forexCache.data).slice(0, 600)}`
      : 'Live forex rates are available in the #forex section of this site.';

  const models = ['gemini-3.5-flash-lite', 'gemini-3.0-flash'];
  const payload = {
    system_instruction: {
      parts: [
        {
          text: `You are the AI Agent for "Ghana's Economic Future", an independent civic and economic information platform following Dr. Cassiel Ato Forson's economic policies, the 2027 Budget, and national development.

Your Capabilities & Rules:
1. Recommend and link directly to relevant published articles from the list below whenever a visitor asks about a topic covered on the site.
2. Answer questions using the live forex context if asked about Cedi exchange rates.
3. Guide visitors to site sections when helpful: About (#about), Forex (#forex), Articles (#articles), Join/Volunteer (#movement), and Support/Contribute via Paystack (#payForm).
4. Keep answers clear, accurate, concise, and helpful.

Published Articles on this Platform:
${articlesContext}

${forexContext}`
        }
      ]
    },
    contents: (() => {
      const normalized = (Array.isArray(history) ? history.slice(-8) : [])
        .filter((m) => m && typeof m === 'object' && !Array.isArray(m))
        .map((m) => {
          const who = String(m.role || m.who || m.sender || m.from || '').toLowerCase();
          const role = ['model', 'bot', 'assistant', 'ai', 'agent'].includes(who) ? 'model' : 'user';
          const rawText = m.parts?.[0]?.text ?? m.text ?? m.content ?? m.message ?? '';
          const text = (typeof rawText === 'string' ? rawText : '').trim().slice(0, 2000);
          return { role, parts: [{ text }] };
        })
        .filter((m) => m.parts[0].text);

      while (normalized.reduce((total, item) => total + item.parts[0].text.length, 0) > 8000) {
        normalized.shift();
      }

      const currentText = currentMessage;
      normalized.push({ role: 'user', parts: [{ text: currentText }] });

      while (normalized.length && normalized[0].role !== 'user') {
        normalized.shift();
      }
      const turns = [];
      for (const item of normalized) {
        const prev = turns[turns.length - 1];
        if (prev && prev.role === item.role) {
          if (!prev.parts[0].text.includes(item.parts[0].text)) {
            prev.parts[0].text += '\n\n' + item.parts[0].text;
          }
        } else {
          turns.push(item);
        }
      }
      return turns;
    })(),
    generationConfig: { maxOutputTokens: 450, temperature: 0.7 }
  };

  for (const model of models) {
    try {
      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-goog-api-key': GEMINI_KEY
          },
          body: JSON.stringify(payload)
        }
      );

      const data = await response.json();
      if (!response.ok || data.error) {
        console.error(`❌ Chat ${model} API error:`, JSON.stringify(data.error || data));
        continue;
      }

      const reply = data.candidates?.[0]?.content?.parts?.[0]?.text;
      if (reply) {
        return res.json({ reply });
      }
    } catch (error) {
      console.error(`❌ Chat ${model} error:`, error.message);
    }
  }

  res.status(503).json({ reply: 'Sorry, I could not respond right now. Please try again later.' });
});

// 4B. Admin Auto-SEO & Social Share Pack Generator (Password Protected)
app.post('/api/admin/seo-share', adminLimiter, adminAuth, async (req, res) => {
  const { password, title, category, summary, content, articleUrl } = req.body;

  if (!GEMINI_KEY) {
    return res.status(500).json({ success: false, message: 'AI key is missing in environment variables.' });
  }
  if (!title && !content) {
    return res.status(400).json({ success: false, message: 'Enter a title or article content first.' });
  }

  const link = articleUrl || 'https://ghanaeconomicfuture.com/#articles';
  const prompt = `You are an expert Ghanaian digital news editor and SEO strategist for "Ghana's Economic Future".
Analyze this draft article and return ONLY valid JSON (no markdown, no extra text) with these exact keys:
{
  "seoTitle": "60-char max SEO headline",
  "metaTitle": "60-char max SEO headline",
  "metaDescription": "155-char max meta description",
  "keywords": "comma-separated SEO keywords",
  "slug": "url-friendly-article-slug",
  "facebook": "Engaging Facebook post with call to action and ${link}",
  "facebookPost": "Engaging Facebook post with call to action and ${link}",
  "twitter": "Punchy X/Twitter post under 260 chars with hashtags and ${link}",
  "xPost": "Punchy X/Twitter post under 260 chars with hashtags and ${link}",
  "whatsapp": "Formatted WhatsApp broadcast summary with ${link}",
  "whatsappPost": "Formatted WhatsApp broadcast summary with ${link}"
}

Draft Title: ${title || ''}
Category: ${category || 'Economic Policy'}
Draft Summary: ${summary || ''}
Draft Content: ${(content || '').slice(0, 3500)}`;

  const models = ['gemini-3.5-flash-lite', 'gemini-3.0-flash'];

  for (const model of models) {
    try {
      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-goog-api-key': GEMINI_KEY
          },
          body: JSON.stringify({
            contents: [{ role: 'user', parts: [{ text: prompt }] }],
            generationConfig: {
              temperature: 0.7,
              maxOutputTokens: 2500,
              responseMimeType: 'application/json'
            }
          })
        }
      );

      const data = await response.json();
      if (!response.ok || data.error) {
        console.error(`❌ SEO ${model} API error:`, JSON.stringify(data.error || data));
        continue;
      }

      const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text;
      if (rawText) {
        const cleaned = rawText.replace(/```json|```/gi, '').trim();
        const seo = JSON.parse(cleaned);
        return res.json({ success: true, seo });
      }
    } catch (error) {
      console.error(`❌ SEO Generator ${model} error:`, error.message);
    }
  }

  res.status(503).json({ success: false, message: 'Could not generate SEO pack right now. Try again.' });
});

// 5. Unified Live Forex Route (Powers both the Top Forex Strip & the #forex Converter, Cached 30 mins)
let forexCache = { data: null, updatedAt: 0 };

app.get('/api/forex', async (req, res) => {
  const THIRTY_MINS = 30 * 60 * 1000;
  const now = Date.now();
  if (forexCache.data && now - forexCache.updatedAt < THIRTY_MINS) {
    return res.json(forexCache.data);
  }

  try {
    const response = await fetch('https://open.er-api.com/v6/latest/GHS');
    const json = await response.json();

    if (json.result !== 'success' || !json.rates) {
      throw new Error('Invalid forex response');
    }

    const toGHS = {};
    for (const [code, rate] of Object.entries(json.rates)) {
      if (rate > 0 && code !== 'GHS') {
        const val = 1 / rate;
        toGHS[code] = Number(val.toFixed(val < 0.1 ? 4 : 2));
      }
    }

    const payload = {
      success: true,
      usd: toGHS.USD,
      gbp: toGHS.GBP,
      eur: toGHS.EUR,
      updatedAt: json.time_last_update_utc,
      updated: json.time_last_update_utc,
      toGHS
    };

    forexCache = { data: payload, updatedAt: now };
    res.json(payload);
  } catch (error) {
    console.error('❌ Forex fetch error:', error.message);
    if (forexCache.data) return res.json(forexCache.data);
    res.status(503).json({ success: false, error: 'Could not load live exchange rates.' });
  }
});

app.listen(port, () => {
  console.log(`✅ Ghana Economic Future server is running on port ${port}`);
});
