import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { MongoClient, ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";

// ===== CONFIG =====
const PORT = process.env.PORT || 5000;
const CLIENT_URL = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/$/, "");
const MONGODB_URI = process.env.MONGODB_URI;
const MONGODB_DB = process.env.MONGODB_DB || "pizzahub";
const AUTH_JWKS_URL = process.env.AUTH_JWKS_URL;
const AUTH_ISSUER = process.env.AUTH_ISSUER;
const AUTH_AUDIENCE = process.env.AUTH_AUDIENCE;

const REQUIRED_ENV = [
  "MONGODB_URI",
  "CLIENT_URL",
  "AUTH_JWKS_URL",
  "AUTH_ISSUER",
  "AUTH_AUDIENCE",
  "STRIPE_SECRET_KEY",
  "STRIPE_WEBHOOK_SECRET",
  "STRIPE_PREMIUM_PRICE_ID",
  "IMGBB_API_KEY",
];

function missingEnv() {
  return REQUIRED_ENV.filter((name) => !process.env[name]);
}

// Fail fast with a clear message on startup, except that /api/health must
// still answer (e.g. during deployment checks before env is configured).
// Other routes surface a SERVER_CONFIG_ERROR instead of crashing the process.
const missing = missingEnv();
if (missing.length > 0) {
  console.error(
    `[config] Missing required environment variables: ${missing.join(", ")}. ` +
      `Copy .env.example to .env and fill them in. /api/health will still respond.`
  );
}

// ===== HELPERS: errors =====
class AppError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function configError(name) {
  return new AppError(500, "SERVER_CONFIG_ERROR", `Server configuration error: ${name} is not set.`);
}

// ===== DATABASE (cached Mongo client promise, serverless-friendly) =====
let clientPromise = null;
let indexesPromise = null;

function getClientPromise() {
  if (!MONGODB_URI) throw configError("MONGODB_URI");
  if (!clientPromise) {
    const client = new MongoClient(MONGODB_URI, { maxPoolSize: 10 });
    clientPromise = client.connect();
  }
  return clientPromise;
}

async function getDb() {
  const client = await getClientPromise();
  return client.db(MONGODB_DB);
}

async function ensureIndexes(db) {
  try {
    await Promise.all([
      db.collection("menuItems").createIndex({ status: 1 }),
      db.collection("menuItems").createIndex({ vendorId: 1 }),
      db
        .collection("menuItems")
        .createIndex(
          { itemName: "text", description: "text", location: "text" },
          { name: "menu_text_search" }
        )
        .catch(() => {}),
      db.collection("orders").createIndex({ customerId: 1 }),
      db.collection("orders").createIndex({ vendorId: 1 }),
      db.collection("orders").createIndex({ customerId: 1, itemId: 1, deliveryDate: 1 }),
      db
        .collection("transactions")
        .createIndex(
          { stripeSessionId: 1 },
          { unique: true, sparse: true, name: "uniq_stripe_session" }
        )
        .catch(() => {}),
      db
        .collection("transactions")
        .createIndex(
          { stripeInvoiceId: 1 },
          { unique: true, sparse: true, name: "uniq_stripe_invoice" }
        )
        .catch(() => {}),
      db.collection("users").createIndex({ email: 1 }),
    ]);
  } catch (err) {
    console.error("[db] Failed to create indexes:", err?.message || err);
  }
}

async function getCollection(name) {
  const db = await getDb();
  if (!indexesPromise) indexesPromise = ensureIndexes(db);
  await indexesPromise;
  return db.collection(name);
}

// ===== APP & MIDDLEWARE =====
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(helmet());
app.use(
  cors({
    origin: CLIENT_URL,
    credentials: true,
    allowedHeaders: ["Content-Type", "Authorization"],
    methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
  })
);

// __WEBHOOK_ROUTE__ (mounted before express.json(), added in the Stripe webhook step)

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true, limit: "1mb" }));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: { code: "RATE_LIMITED", message: "Too many requests, please try again later." } },
});
app.use("/api", apiLimiter);

// ===== ROUTES: ROOT & HEALTH =====
app.get("/", (req, res) => {
  res.json({ ok: true, name: "PizzaHub Server", status: "running" });
});

app.get("/api/health", (req, res) => {
  res.json({ ok: true });
});

// ===== HELPERS: ids & user serialization =====
// __HELPERS__ (pagination, zod schemas, plan helpers are added in the next step)

function toId(value) {
  if (value instanceof ObjectId) return value;
  if (typeof value !== "string" || !value) return null;
  return ObjectId.isValid(value) ? new ObjectId(value) : null;
}

function requireId(value) {
  const id = toId(value);
  if (!id) throw new AppError(400, "INVALID_ID", "Invalid id provided.");
  return id;
}

// Whitelisted user fields — never leak password hashes or adapter internals.
function sanitizeUser(user) {
  if (!user) return null;
  return {
    _id: String(user._id),
    name: user.name ?? null,
    email: user.email ?? null,
    image: user.image ?? null,
    role: user.role ?? "customer",
    isBlocked: Boolean(user.isBlocked),
    businessName: user.businessName ?? null,
    subscriptionPlan: user.subscriptionPlan ?? "free",
    subscriptionExpiresAt: user.subscriptionExpiresAt ?? null,
    cancelAtPeriodEnd: Boolean(user.cancelAtPeriodEnd),
    stripeCustomerId: user.stripeCustomerId ?? null,
    stripeSubscriptionId: user.stripeSubscriptionId ?? null,
    ...(user.createdAt ? { createdAt: user.createdAt } : {}),
    ...(user.updatedAt ? { updatedAt: user.updatedAt } : {}),
  };
}

async function findUserById(idString) {
  const users = await getCollection("users");
  const oid = toId(idString);
  if (oid) {
    const byObjectId = await users.findOne({ _id: oid });
    if (byObjectId) return byObjectId;
  }
  // Better Auth's Mongo adapter may store _id as a plain string in some setups.
  return users.findOne({ _id: String(idString) });
}

// ===== MIDDLEWARE: AUTH (Better Auth JWT via remote JWKS) =====
let jwks = null;
function getJwks() {
  if (!AUTH_JWKS_URL) throw configError("AUTH_JWKS_URL");
  try {
    if (!jwks) jwks = createRemoteJWKSet(new URL(AUTH_JWKS_URL));
  } catch {
    throw configError("AUTH_JWKS_URL");
  }
  return jwks;
}

async function verifyAndLoadUser(token) {
  let payload;
  try {
    payload = await jwtVerify(token, getJwks(), {
      ...(AUTH_ISSUER ? { issuer: AUTH_ISSUER } : {}),
      ...(AUTH_AUDIENCE ? { audience: AUTH_AUDIENCE } : {}),
    });
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw new AppError(401, "INVALID_TOKEN", "Token is invalid or expired.");
  }
  const subject = payload.sub || payload.id;
  if (!subject) throw new AppError(401, "INVALID_TOKEN", "Token is invalid or expired.");
  const user = await findUserById(subject);
  if (!user) throw new AppError(403, "USER_NOT_FOUND", "User not found.");
  return user;
}

function bearerToken(req) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  if (!/^Bearer$/i.test(scheme || "") || !token) return null;
  return token.trim();
}

const requireAuth = asyncHandler(async (req, res, next) => {
  const token = bearerToken(req);
  if (!token) {
    throw new AppError(401, "UNAUTHORIZED", "Missing or invalid Authorization header.");
  }
  const user = await verifyAndLoadUser(token);
  if (user.isBlocked) {
    throw new AppError(403, "USER_BLOCKED", "Your account has been blocked.");
  }
  req.dbUser = user;
  req.user = sanitizeUser(user);
  next();
});

const optionalAuth = asyncHandler(async (req, res, next) => {
  const token = bearerToken(req);
  if (!token) return next();
  try {
    const user = await verifyAndLoadUser(token);
    if (!user.isBlocked) {
      req.dbUser = user;
      req.user = sanitizeUser(user);
    }
  } catch {
    // Public route: an invalid/expired token is treated as anonymous.
  }
  next();
});

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) {
      return next(new AppError(401, "UNAUTHORIZED", "Authentication required."));
    }
    if (!roles.includes(req.user.role)) {
      return next(new AppError(403, "FORBIDDEN", "You do not have permission to perform this action."));
    }
    next();
  };
}

// ===== ROUTES: CURRENT USER =====
app.get("/api/me", requireAuth, asyncHandler(async (req, res) => {
  res.json({ data: req.user });
}));

app.patch("/api/me", requireAuth, asyncHandler(async (req, res) => {
  const body = req.body || {};
  const updates = {};
  const details = {};
  if ("name" in body) {
    if (typeof body.name !== "string" || !body.name.trim() || body.name.length > 100) {
      details.name = "Name must be a non-empty string (max 100 characters).";
    } else updates.name = body.name.trim();
  }
  if ("image" in body) {
    if (body.image !== null && (typeof body.image !== "string" || body.image.length > 2000)) {
      details.image = "Image must be a URL string.";
    } else updates.image = body.image;
  }
  // businessName is vendor-only; other roles have it stripped.
  if ("businessName" in body && req.user.role === "vendor") {
    if (body.businessName !== null && (typeof body.businessName !== "string" || body.businessName.length > 120)) {
      details.businessName = "Business name must be a string (max 120 characters).";
    } else updates.businessName = body.businessName;
  }
  if (Object.keys(details).length > 0) {
    throw new AppError(400, "VALIDATION_ERROR", "Validation failed.", details);
  }
  // role / isBlocked / subscriptionPlan / email etc. are intentionally ignored.
  if (Object.keys(updates).length === 0) {
    return res.json({ data: req.user });
  }
  const users = await getCollection("users");
  updates.updatedAt = new Date();
  await users.updateOne({ _id: req.dbUser._id }, { $set: updates });
  const updated = await findUserById(req.user._id);
  res.json({ data: sanitizeUser(updated) });
}));

// __NEXT_SECTION__

// ===== 404 & CENTRAL ERROR HANDLER =====
app.use((req, res) => {
  res.status(404).json({ error: { code: "NOT_FOUND", message: "Route not found." } });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err instanceof AppError) {
    const body = { error: { code: err.code, message: err.message } };
    if (err.details !== undefined) body.error.details = err.details;
    return res.status(err.status).json(body);
  }
  // JSON body parse failures
  if (err && err.type === "entity.parse.failed") {
    return res
      .status(400)
      .json({ error: { code: "VALIDATION_ERROR", message: "Request body is not valid JSON." } });
  }
  if (err && err.type === "entity.too.large") {
    return res
      .status(413)
      .json({ error: { code: "PAYLOAD_TOO_LARGE", message: "Request body is too large." } });
  }
  console.error("[error]", err?.stack || err);
  return res
    .status(500)
    .json({ error: { code: "INTERNAL_ERROR", message: "Unexpected server error." } });
});

export default app;

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`PizzaHub server listening on port ${PORT}`);
  });
}
