import 'dotenv/config';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import multer from 'multer';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  initDatabase,
  ALLOWED_CATEGORIES,
  ALLOWED_ORDER_STATUSES,
  countAdmins,
  findAdminByUsername,
  findAdminById,
  createInitialAdminAtomically,
  updateAdminPassword,
  listProducts,
  getProductById,
  createProduct,
  updateProduct,
  deleteProductById,
  createOrder,
  listOrders,
  updateOrderStatus,
} from './database/db.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.resolve(__dirname, 'public');
const UPLOADS_DIR = path.resolve(__dirname, 'uploads');
const SRC_ASSETS_DIR = path.resolve(__dirname, 'src', 'assets');
const COOKIE_NAME = 'the_hood_session';
const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 Mo

// Official store contact & payment coordinates
const STORE_CONTACT = {
  brand: 'THE HOOD',
  phone: '+2250788884007',
  whatsappNumber: '2250788884007',
  email: 'Grahammalick707@gmail.com',
};

// Ephemeral fallback secret if JWT_SECRET is unset (never hardcoded)
const JWT_SECRET =
  (process.env.JWT_SECRET && process.env.JWT_SECRET.trim().length >= 16
    ? process.env.JWT_SECRET.trim()
    : crypto.randomBytes(32).toString('hex'));

// Dummy hash for constant-time login response when username does not exist
const DUMMY_PASSWORD_HASH = bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), 12);

fs.mkdirSync(UPLOADS_DIR, { recursive: true });
initDatabase();

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');

// --- Security headers via Helmet ---
const aiStudioCspRaw = (process.env.CSP_HEADER_VALUE || '').trim();
const isAiStudioPreview = Boolean(
  aiStudioCspRaw || (process.env.APP_URL && process.env.APP_URL.includes('.run.app'))
);
const enableFrameDeny = !isAiStudioPreview && process.env.ENABLE_FRAME_DENY === 'true';

function resolveFrameAncestors(): string[] {
  if (enableFrameDeny) {
    return ["'none'"];
  }
  if (aiStudioCspRaw) {
    const cleaned = aiStudioCspRaw.replace(/^frame-ancestors\s+/i, '').replace(/;+\s*$/, '');
    const tokens = cleaned.split(/\s+/).filter(Boolean);
    if (tokens.length > 0) {
      return tokens;
    }
  }
  return [
    "'self'",
    'https://aistudio.google.com',
    'https://*.google.com',
    'https://*.googleusercontent.com',
    'https://*.run.app',
  ];
}

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com'],
        imgSrc: ["'self'", 'data:', 'blob:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: resolveFrameAncestors(),
        upgradeInsecureRequests: null,
      },
    },
    frameguard: enableFrameDeny ? { action: 'deny' } : false,
    noSniff: true,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    crossOriginOpenerPolicy: isAiStudioPreview ? false : { policy: 'same-origin' },
    crossOriginResourcePolicy: isAiStudioPreview ? false : { policy: 'same-origin' },
  })
);

app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));
app.use(cookieParser());

// --- Rate limiters ---
const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 8,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'Trop de tentatives de connexion. Veuillez réessayer dans 15 minutes.',
  },
});

const orderRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'Trop de commandes soumises en peu de temps. Veuillez patienter quelques minutes.',
  },
});

// --- Input sanitization helpers ---
function cleanText(value: unknown, maxLength: number): string {
  if (typeof value !== 'string') {
    return '';
  }
  return value
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

function cleanMultilineText(value: unknown, maxLength: number): string {
  if (typeof value !== 'string') {
    return '';
  }
  return value
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/[<>]/g, '')
    .trim()
    .slice(0, maxLength);
}

function parsePositiveInt(value: unknown): number | null {
  const num = Number(value);
  if (!Number.isFinite(num) || !Number.isInteger(num) || num <= 0) {
    return null;
  }
  return num;
}

function isValidImagePath(url: string): boolean {
  return (
    url.startsWith('/uploads/') ||
    url.startsWith('/src/assets/images/') ||
    url.startsWith('/assets/')
  );
}

function isSafeEmail(email: string): boolean {
  if (!email) return true;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 120;
}

function isSafePhone(phone: string): boolean {
  return /^[+\d\s().-]{7,25}$/.test(phone);
}

// --- Multer secure image upload (memory storage + magic bytes check) ---
const ALLOWED_MIME_TO_EXT: Record<string, string> = {
  'image/jpeg': '.jpg',
  'image/png': '.png',
  'image/webp': '.webp',
};
const ALLOWED_EXTENSIONS = new Set(['.jpg', '.jpeg', '.png', '.webp']);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
  },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    if (!ALLOWED_MIME_TO_EXT[file.mimetype] || !ALLOWED_EXTENSIONS.has(ext)) {
      cb(new Error('Format d’image non autorisé. Formats acceptés : JPG, JPEG, PNG, WEBP.'));
      return;
    }
    cb(null, true);
  },
});

function detectImageTypeFromMagicBytes(buffer: Buffer): '.jpg' | '.png' | '.webp' | null {
  if (!buffer || buffer.length < 12) return null;
  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return '.jpg';
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return '.png';
  }
  // WEBP: RIFF....WEBP
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return '.webp';
  }
  return null;
}

function saveValidatedUpload(file: Express.Multer.File): string {
  const verifiedExt = detectImageTypeFromMagicBytes(file.buffer);
  if (!verifiedExt) {
    throw new Error('Le fichier envoyé ne correspond pas à une image JPG, PNG ou WEBP valide.');
  }
  const randomFilename = `${crypto.randomUUID()}${verifiedExt}`;
  const destination = path.resolve(UPLOADS_DIR, randomFilename);
  if (!destination.startsWith(UPLOADS_DIR + path.sep)) {
    throw new Error('Chemin de destination invalide.');
  }
  fs.writeFileSync(destination, file.buffer, { mode: 0o644 });
  return `/uploads/${randomFilename}`;
}

function removeLocalUploadIfOwned(imageUrl: string | null | undefined): void {
  if (!imageUrl || !imageUrl.startsWith('/uploads/')) {
    return;
  }
  const filename = path.basename(imageUrl);
  const resolvedPath = path.resolve(UPLOADS_DIR, filename);
  if (!resolvedPath.startsWith(UPLOADS_DIR + path.sep)) {
    return;
  }
  if (fs.existsSync(resolvedPath)) {
    try {
      fs.unlinkSync(resolvedPath);
    } catch {
      // Ignore cleanup errors for missing files
    }
  }
}

// --- Session & Auth helpers ---
interface AuthenticatedRequest extends Request {
  admin?: { id: number; username: string };
}

function isHttpsRequest(req: Request): boolean {
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  return req.secure || forwardedProto === 'https';
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const isHttps = isHttpsRequest(req);
  const forceStrict = !isAiStudioPreview && process.env.COOKIE_SAMESITE === 'strict';
  const maxAgeSeconds = 60 * 60 * 8; // 8 hours

  if (isHttps && !forceStrict) {
    // Support embedded HTTPS preview iframes while keeping HttpOnly & Secure
    res.setHeader(
      'Set-Cookie',
      `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=None; Partitioned`
    );
  } else {
    res.cookie(COOKIE_NAME, token, {
      httpOnly: true,
      secure: isHttps,
      sameSite: 'strict',
      path: '/',
      maxAge: maxAgeSeconds * 1000,
    });
  }
}

function clearSessionCookie(req: Request, res: Response): void {
  const isHttps = isHttpsRequest(req);
  const forceStrict = !isAiStudioPreview && process.env.COOKIE_SAMESITE === 'strict';

  if (isHttps && !forceStrict) {
    res.setHeader(
      'Set-Cookie',
      `${COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned`
    );
  } else {
    res.clearCookie(COOKIE_NAME, {
      httpOnly: true,
      secure: isHttps,
      sameSite: 'strict',
      path: '/',
    });
  }
}

function extractToken(req: Request): string | null {
  const cookieToken = req.cookies?.[COOKIE_NAME];
  if (typeof cookieToken === 'string' && cookieToken.length > 0) {
    return cookieToken;
  }
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return null;
}

function verifyCsrfProtection(req: Request, res: Response, next: NextFunction): void {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    next();
    return;
  }
  const hasCustomHeader = req.headers['x-requested-with'] === 'XMLHttpRequest';
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] || req.headers.host || '').toString().split(',')[0].trim();

  if (hasCustomHeader) {
    next();
    return;
  }
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost === host) {
        next();
        return;
      }
    } catch {
      // Invalid Origin header
    }
  }
  res.status(403).json({ error: 'Requête refusée (protection CSRF).' });
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentification administrateur requise.' });
    return;
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET) as { sub?: number; username?: string };
    if (!payload.sub) {
      res.status(401).json({ error: 'Session invalide.' });
      return;
    }
    const admin = findAdminById(Number(payload.sub));
    if (!admin) {
      res.status(401).json({ error: 'Compte administrateur introuvable.' });
      return;
    }
    req.admin = { id: admin.id, username: admin.username };
    next();
  } catch {
    res.status(401).json({ error: 'Session expirée ou invalide. Veuillez vous reconnecter.' });
  }
}

// --- Static assets ---
app.use(
  '/uploads',
  (_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'");
    next();
  },
  express.static(UPLOADS_DIR, { dotfiles: 'deny', index: false, maxAge: '7d' })
);

app.use(
  '/src/assets',
  express.static(SRC_ASSETS_DIR, { dotfiles: 'deny', index: false, maxAge: '7d' })
);

app.use(express.static(PUBLIC_DIR, { dotfiles: 'deny', index: false }));

// --- Public API Routes ---
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', brand: STORE_CONTACT.brand });
});

app.get('/api/products', (req, res) => {
  const category = cleanText(req.query.category, 40);
  const search = cleanText(req.query.q, 80);
  const products = listProducts({ category, search });
  res.json({ products, categories: ALLOWED_CATEGORIES });
});

app.get('/api/products/:id', (req, res) => {
  const id = parsePositiveInt(req.params.id);
  if (!id) {
    res.status(400).json({ error: 'Identifiant produit invalide.' });
    return;
  }
  const product = getProductById(id);
  if (!product) {
    res.status(404).json({ error: 'Article introuvable.' });
    return;
  }
  res.json({ product });
});

app.post('/api/orders', orderRateLimiter, (req, res) => {
  const customer_name = cleanText(req.body?.customer_name, 80);
  const customer_phone = cleanText(req.body?.customer_phone, 30);
  const customer_email = cleanText(req.body?.customer_email, 120);
  const delivery_address = cleanText(req.body?.delivery_address, 200);
  const notes = cleanMultilineText(req.body?.notes, 400);
  const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];

  if (customer_name.length < 2) {
    res.status(400).json({ error: 'Veuillez renseigner votre nom complet.' });
    return;
  }
  if (!isSafePhone(customer_phone)) {
    res.status(400).json({ error: 'Veuillez indiquer un numéro de téléphone valide.' });
    return;
  }
  if (!isSafeEmail(customer_email)) {
    res.status(400).json({ error: 'Adresse email invalide.' });
    return;
  }
  if (delivery_address.length < 4) {
    res.status(400).json({ error: 'Veuillez indiquer votre adresse ou commune de livraison.' });
    return;
  }
  if (rawItems.length === 0 || rawItems.length > 30) {
    res.status(400).json({ error: 'Votre panier est vide ou contient trop de lignes.' });
    return;
  }

  // Recompute authoritative prices strictly from database
  const verifiedItems: Array<{
    product_id: number;
    name: string;
    category: string;
    unit_price: number;
    quantity: number;
    line_total: number;
  }> = [];

  let totalFcfa = 0;

  for (const rawItem of rawItems) {
    const productId = parsePositiveInt(rawItem?.product_id ?? rawItem?.id);
    const quantity = parsePositiveInt(rawItem?.quantity);
    if (!productId || !quantity || quantity > 50) {
      res.status(400).json({ error: 'Article ou quantité invalide dans le panier.' });
      return;
    }
    const dbProduct = getProductById(productId);
    if (!dbProduct) {
      res.status(404).json({ error: `Un article de votre panier n’est plus disponible.` });
      return;
    }
    const lineTotal = dbProduct.price * quantity;
    totalFcfa += lineTotal;
    verifiedItems.push({
      product_id: dbProduct.id,
      name: dbProduct.name,
      category: dbProduct.category,
      unit_price: dbProduct.price,
      quantity,
      line_total: lineTotal,
    });
  }

  const randomSuffix = crypto.randomBytes(3).toString('hex').toUpperCase();
  const orderCode = `TH-${new Date().getFullYear()}-${randomSuffix}`;

  const savedOrder = createOrder({
    order_code: orderCode,
    customer_name,
    customer_phone,
    customer_email,
    delivery_address,
    notes,
    items_json: JSON.stringify(verifiedItems),
    total_fcfa: totalFcfa,
  });

  res.status(201).json({
    order: {
      ...savedOrder,
      items: verifiedItems,
    },
    payment: STORE_CONTACT,
  });
});

// --- Admin Authentication Routes ---
app.get('/api/admin/status', (req: AuthenticatedRequest, res) => {
  const needsSetup = countAdmins() === 0;
  let authenticated = false;
  let username: string | null = null;

  const token = extractToken(req);
  if (token && !needsSetup) {
    try {
      const payload = jwt.verify(token, JWT_SECRET) as { sub?: number };
      if (payload.sub) {
        const admin = findAdminById(Number(payload.sub));
        if (admin) {
          authenticated = true;
          username = admin.username;
        }
      }
    } catch {
      authenticated = false;
    }
  }

  res.json({ needsSetup, authenticated, username });
});

app.post('/api/admin/setup', authRateLimiter, verifyCsrfProtection, async (req, res) => {
  if (countAdmins() > 0) {
    res.status(409).json({ error: 'Un compte administrateur est déjà configuré.' });
    return;
  }

  const username = cleanText(req.body?.username || 'admin', 40).toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
    res.status(400).json({
      error: 'Identifiant invalide (3 à 32 caractères alphanumériques, points ou tirets).',
    });
    return;
  }
  if (password.length < 8 || password.length > 128) {
    res.status(400).json({
      error: 'Le mot de passe doit contenir au moins 8 caractères.',
    });
    return;
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const created = createInitialAdminAtomically(username, passwordHash);
  if (!created) {
    res.status(409).json({ error: 'La configuration initiale a déjà été effectuée.' });
    return;
  }

  const token = jwt.sign({ sub: created.id, username: created.username }, JWT_SECRET, {
    expiresIn: '8h',
  });
  setSessionCookie(req, res, token);

  res.status(201).json({
    authenticated: true,
    username: created.username,
    token,
  });
});

app.post('/api/login', authRateLimiter, verifyCsrfProtection, async (req, res) => {
  if (countAdmins() === 0) {
    res.status(400).json({
      error: 'Aucun compte administrateur configuré. Complétez la configuration initiale.',
      needsSetup: true,
    });
    return;
  }

  const username = cleanText(req.body?.username, 40).toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!username || !password) {
    res.status(400).json({ error: 'Identifiant et mot de passe requis.' });
    return;
  }

  const admin = findAdminByUsername(username);
  const hashToCompare = admin ? admin.password_hash : DUMMY_PASSWORD_HASH;
  const isValid = await bcrypt.compare(password, hashToCompare);

  if (!admin || !isValid) {
    res.status(401).json({ error: 'Identifiant ou mot de passe incorrect.' });
    return;
  }

  const token = jwt.sign({ sub: admin.id, username: admin.username }, JWT_SECRET, {
    expiresIn: '8h',
  });
  setSessionCookie(req, res, token);

  res.json({
    authenticated: true,
    username: admin.username,
    token,
  });
});

app.post('/api/logout', verifyCsrfProtection, (req, res) => {
  clearSessionCookie(req, res);
  res.json({ authenticated: false });
});

app.post(
  '/api/admin/change-password',
  verifyCsrfProtection,
  requireAdmin,
  async (req: AuthenticatedRequest, res) => {
    const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

    if (newPassword.length < 8 || newPassword.length > 128) {
      res.status(400).json({ error: 'Le nouveau mot de passe doit contenir au moins 8 caractères.' });
      return;
    }

    const admin = findAdminById(req.admin!.id);
    if (!admin) {
      res.status(404).json({ error: 'Compte administrateur introuvable.' });
      return;
    }

    const validCurrent = await bcrypt.compare(currentPassword, admin.password_hash);
    if (!validCurrent) {
      res.status(401).json({ error: 'Mot de passe actuel incorrect.' });
      return;
    }

    const newHash = await bcrypt.hash(newPassword, 12);
    updateAdminPassword(admin.id, newHash);
    res.json({ message: 'Mot de passe mis à jour avec succès.' });
  }
);

// --- Admin Product Management Routes ---
function handleSingleImageUpload(req: Request, res: Response, next: NextFunction): void {
  upload.single('image')(req, res, (err: unknown) => {
    if (err) {
      if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
        res.status(400).json({ error: 'L’image dépasse la taille maximale autorisée de 5 Mo.' });
        return;
      }
      const message = err instanceof Error ? err.message : 'Erreur lors du téléversement de l’image.';
      res.status(400).json({ error: message });
      return;
    }
    next();
  });
}

app.post(
  '/api/admin/products',
  verifyCsrfProtection,
  requireAdmin,
  handleSingleImageUpload,
  (req: AuthenticatedRequest, res) => {
    const name = cleanText(req.body?.name, 100);
    const category = cleanText(req.body?.category, 40);
    const description = cleanMultilineText(req.body?.description, 800);
    const price = parsePositiveInt(req.body?.price);
    const inStock = req.body?.in_stock === '0' || req.body?.in_stock === false ? 0 : 1;

    if (name.length < 2) {
      res.status(400).json({ error: 'Le nom de l’article doit contenir au moins 2 caractères.' });
      return;
    }
    if (!ALLOWED_CATEGORIES.includes(category)) {
      res.status(400).json({ error: 'Catégorie invalide (Vêtements, Casques ou Audiophones).' });
      return;
    }
    if (description.length < 6) {
      res.status(400).json({ error: 'Veuillez ajouter une description claire de l’article.' });
      return;
    }
    if (!price || price > 50000000) {
      res.status(400).json({ error: 'Veuillez indiquer un prix valide en FCFA.' });
      return;
    }

    let imageUrl = '/assets/logo.svg';
    if (req.file) {
      try {
        imageUrl = saveValidatedUpload(req.file);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Image invalide.' });
        return;
      }
    }

    const created = createProduct({
      name,
      category,
      description,
      price,
      image_url: imageUrl,
      in_stock: inStock,
    });

    res.status(201).json({ product: created });
  }
);

app.put(
  '/api/admin/products/:id',
  verifyCsrfProtection,
  requireAdmin,
  handleSingleImageUpload,
  (req: AuthenticatedRequest, res) => {
    const id = parsePositiveInt(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Identifiant produit invalide.' });
      return;
    }
    const existing = getProductById(id);
    if (!existing) {
      res.status(404).json({ error: 'Article introuvable.' });
      return;
    }

    const name = cleanText(req.body?.name, 100);
    const category = cleanText(req.body?.category, 40);
    const description = cleanMultilineText(req.body?.description, 800);
    const price = parsePositiveInt(req.body?.price);
    const inStock = req.body?.in_stock === '0' || req.body?.in_stock === false ? 0 : 1;

    if (name.length < 2) {
      res.status(400).json({ error: 'Le nom de l’article doit contenir au moins 2 caractères.' });
      return;
    }
    if (!ALLOWED_CATEGORIES.includes(category)) {
      res.status(400).json({ error: 'Catégorie invalide.' });
      return;
    }
    if (description.length < 6) {
      res.status(400).json({ error: 'Description trop courte.' });
      return;
    }
    if (!price || price > 50000000) {
      res.status(400).json({ error: 'Prix invalide en FCFA.' });
      return;
    }

    let imageUrl = existing.image_url;
    if (req.file) {
      try {
        const uploadedUrl = saveValidatedUpload(req.file);
        removeLocalUploadIfOwned(existing.image_url);
        imageUrl = uploadedUrl;
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Image invalide.' });
        return;
      }
    } else if (!isValidImagePath(imageUrl)) {
      imageUrl = '/assets/logo.svg';
    }

    const updated = updateProduct(id, {
      name,
      category,
      description,
      price,
      image_url: imageUrl,
      in_stock: inStock,
    });

    res.json({ product: updated });
  }
);

app.delete(
  '/api/admin/products/:id',
  verifyCsrfProtection,
  requireAdmin,
  (req: AuthenticatedRequest, res) => {
    const id = parsePositiveInt(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Identifiant produit invalide.' });
      return;
    }
    const existing = getProductById(id);
    if (!existing) {
      res.status(404).json({ error: 'Article introuvable.' });
      return;
    }

    deleteProductById(id);
    removeLocalUploadIfOwned(existing.image_url);
    res.json({ deleted: true, id });
  }
);

// --- Admin Order Management Routes ---
app.get('/api/admin/orders', requireAdmin, (_req, res) => {
  const rows = listOrders();
  const orders = rows.map((row: Record<string, unknown>) => {
    let items: unknown[] = [];
    try {
      items = JSON.parse(String(row.items_json || '[]'));
    } catch {
      items = [];
    }
    return {
      ...row,
      items,
    };
  });
  res.json({ orders, statuses: ALLOWED_ORDER_STATUSES });
});

app.patch(
  '/api/admin/orders/:id/status',
  verifyCsrfProtection,
  requireAdmin,
  (req: AuthenticatedRequest, res) => {
    const id = parsePositiveInt(req.params.id);
    const status = cleanText(req.body?.status, 30);

    if (!id) {
      res.status(400).json({ error: 'Identifiant commande invalide.' });
      return;
    }
    if (!ALLOWED_ORDER_STATUSES.includes(status)) {
      res.status(400).json({ error: 'Statut de commande invalide.' });
      return;
    }

    const updated = updateOrderStatus(id, status);
    if (!updated) {
      res.status(404).json({ error: 'Commande introuvable.' });
      return;
    }
    res.json({ order: updated });
  }
);

// --- Page Routes ---
app.get('/admin', (_req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'admin.html'));
});

app.get('/', (_req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    res.status(404).json({ error: 'Route API introuvable.' });
    return;
  }
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  const message = err instanceof Error ? err.message : 'Erreur interne du serveur.';
  console.error('[THE HOOD Server Error]', message);
  res.status(500).json({ error: 'Une erreur interne est survenue.' });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`THE HOOD server listening on http://localhost:${PORT}`);
});
