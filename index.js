import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { MongoClient } from "mongodb";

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
