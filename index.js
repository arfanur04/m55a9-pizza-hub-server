import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { MongoClient, ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { z } from "zod";
import multer from "multer";
import Stripe from "stripe";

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

// ===== ROUTES: STRIPE WEBHOOK (raw body, must stay before express.json()) =====
function stripeIdValue(value) {
  if (!value) return null;
  if (typeof value === "string") return value;
  return value.id || null;
}

function subscriptionPeriodEnd(subscription) {
  if (!subscription) return null;
  const seconds =
    subscription.current_period_end || subscription.items?.data?.[0]?.current_period_end || null;
  return seconds ? new Date(seconds * 1000) : null;
}

async function findUserByStripeIds(subscriptionId, customerId) {
  const or = [];
  if (subscriptionId) or.push({ stripeSubscriptionId: subscriptionId });
  if (customerId) or.push({ stripeCustomerId: customerId });
  if (or.length === 0) return null;
  const users = await getCollection("users");
  return users.findOne({ $or: or });
}

async function insertTransactionIdempotent(doc) {
  const transactions = await getCollection("transactions");
  const or = [];
  if (doc.stripeInvoiceId) or.push({ stripeInvoiceId: doc.stripeInvoiceId });
  if (doc.stripeSessionId) or.push({ stripeSessionId: doc.stripeSessionId });
  if (or.length > 0) {
    const existing = await transactions.findOne({ $or: or });
    if (existing) {
      // A formerly failed invoice that is now paid is upgraded in place,
      // everything else is skipped so webhook retries stay idempotent.
      if (existing.status === "failed" && doc.status === "paid") {
        await transactions.updateOne(
          { _id: existing._id },
          { $set: { status: "paid", amount: doc.amount, currency: doc.currency } }
        );
      }
      return existing;
    }
  }
  try {
    const { insertedId } = await transactions.insertOne(doc);
    return { _id: insertedId, ...doc };
  } catch (err) {
    if (err && err.code === 11000) return null; // duplicate, already recorded
    throw err;
  }
}

// Activate Premium from a checkout session Stripe itself reports as paid.
// Used by the webhook (primary) and by the session-reconciliation fallback in
// GET /session/:sessionId (secondary, for local dev where Stripe cannot reach
// localhost to deliver webhooks). Idempotent: transactions are keyed by
// stripeSessionId, so webhook + reconciliation cannot double-record.
async function activatePremiumFromCheckoutSession(obj) {
  if (!obj || obj.payment_status !== "paid") return null;
  const vendorId = obj.metadata?.vendorId || obj.client_reference_id;
  if (!vendorId) return null;
  const user = await findUserById(vendorId);
  if (!user) return null;
  const stripe = getStripe();
  const subscriptionId = stripeIdValue(obj.subscription);
  const customerId = stripeIdValue(obj.customer);
  let periodEnd = null;
  if (subscriptionId) {
    try {
      periodEnd = subscriptionPeriodEnd(await stripe.subscriptions.retrieve(subscriptionId));
    } catch (err) {
      console.error("[stripe] could not retrieve subscription:", err?.message || err);
    }
  }
  if (!periodEnd) periodEnd = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  const users = await getCollection("users");
  await users.updateOne(
    { _id: user._id },
    {
      $set: {
        subscriptionPlan: "premium",
        subscriptionExpiresAt: periodEnd,
        stripeCustomerId: customerId || user.stripeCustomerId || null,
        stripeSubscriptionId: subscriptionId || user.stripeSubscriptionId || null,
        cancelAtPeriodEnd: false,
        updatedAt: new Date(),
      },
    }
  );
  await insertTransactionIdempotent({
    vendorId: user._id,
    plan: "premium",
    amount: obj.amount_total != null ? obj.amount_total / 100 : 0,
    currency: obj.currency || "usd",
    stripeSessionId: obj.id,
    stripeSubscriptionId: subscriptionId,
    stripeInvoiceId: stripeIdValue(obj.invoice),
    status: "paid",
    createdAt: new Date(),
  });
  return user;
}

async function handleStripeEvent(event) {
  const stripe = getStripe();
  const obj = event.data?.object || {};

  if (event.type === "checkout.session.completed") {
    await activatePremiumFromCheckoutSession(obj);
    return;
  }

  if (event.type === "invoice.paid" || event.type === "invoice.payment_failed") {
    const paid = event.type === "invoice.paid";
    const subscriptionId = stripeIdValue(obj.subscription);
    const customerId = stripeIdValue(obj.customer);
    let user = null;
    const vendorId = obj.subscription_details?.metadata?.vendorId || obj.metadata?.vendorId;
    if (vendorId) user = await findUserById(vendorId);
    if (!user) user = await findUserByStripeIds(subscriptionId, customerId);
    if (!user) return;
    let periodEnd = null;
    if (subscriptionId) {
      try {
        periodEnd = subscriptionPeriodEnd(await stripe.subscriptions.retrieve(subscriptionId));
      } catch (err) {
        console.error("[stripe] could not retrieve subscription for invoice:", err?.message || err);
      }
    }
    if (paid) {
      const users = await getCollection("users");
      const updates = {
        subscriptionPlan: "premium",
        cancelAtPeriodEnd: Boolean(user.cancelAtPeriodEnd),
        updatedAt: new Date(),
      };
      if (periodEnd) updates.subscriptionExpiresAt = periodEnd;
      if (customerId) updates.stripeCustomerId = customerId;
      if (subscriptionId) updates.stripeSubscriptionId = subscriptionId;
      await users.updateOne({ _id: user._id }, { $set: updates });
    }
    const paidAmount = paid ? obj.amount_paid ?? obj.amount_due ?? 0 : obj.amount_due ?? 0;
    await insertTransactionIdempotent({
      vendorId: user._id,
      plan: "premium",
      amount: paidAmount / 100,
      currency: obj.currency || "usd",
      stripeSessionId: null,
      stripeSubscriptionId: subscriptionId || user.stripeSubscriptionId || null,
      stripeInvoiceId: obj.id || null,
      status: paid ? "paid" : "failed",
      createdAt: new Date(),
    });
    return;
  }

  if (event.type === "customer.subscription.updated") {
    const user = await findUserByStripeIds(obj.id, stripeIdValue(obj.customer));
    if (!user) return;
    const periodEnd = subscriptionPeriodEnd(obj);
    const updates = {
      cancelAtPeriodEnd: Boolean(obj.cancel_at_period_end),
      updatedAt: new Date(),
    };
    if (periodEnd) updates.subscriptionExpiresAt = periodEnd;
    if (stripeIdValue(obj.customer)) updates.stripeCustomerId = stripeIdValue(obj.customer);
    updates.stripeSubscriptionId = obj.id;
    const users = await getCollection("users");
    if (obj.status === "canceled") {
      await users.updateOne(
        { _id: user._id },
        { $set: { ...updates, subscriptionPlan: "free", stripeSubscriptionId: null, cancelAtPeriodEnd: false } }
      );
      await applyDowngradeRule(user._id);
    } else {
      if (obj.status === "active" || obj.status === "trialing") updates.subscriptionPlan = "premium";
      await users.updateOne({ _id: user._id }, { $set: updates });
    }
    return;
  }

  if (event.type === "customer.subscription.deleted") {
    const user = await findUserByStripeIds(obj.id, stripeIdValue(obj.customer));
    if (!user) return;
    const users = await getCollection("users");
    await users.updateOne(
      { _id: user._id },
      {
        $set: {
          subscriptionPlan: "free",
          subscriptionExpiresAt: null,
          stripeSubscriptionId: null,
          cancelAtPeriodEnd: false,
          updatedAt: new Date(),
        },
      }
    );
    await applyDowngradeRule(user._id);
  }
}

app.post("/api/stripe/webhook", express.raw({ type: "application/json" }), asyncHandler(async (req, res) => {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!secret) throw configError("STRIPE_WEBHOOK_SECRET");
  const stripe = getStripe();
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"], secret);
  } catch (err) {
    console.error("[stripe] webhook signature verification failed:", err?.message || err);
    throw new AppError(400, "INVALID_SIGNATURE", "Invalid webhook signature.");
  }
  try {
    await handleStripeEvent(event);
  } catch (err) {
    console.error("[stripe] webhook handling failed:", err?.message || err);
    throw new AppError(500, "WEBHOOK_HANDLER_ERROR", "Webhook handler failed.");
  }
  res.json({ received: true });
}));

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true, limit: "1mb" }));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 1000,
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
const CATEGORIES = [
  { slug: "classic", label: "Classic Pizzas" },
  { slug: "vegetarian", label: "Vegetarian Pizzas" },
  { slug: "meat-lovers", label: "Meat Lovers" },
  { slug: "specialty", label: "Specialty / Gourmet Pizzas" },
  { slug: "sides", label: "Sides & Appetizers" },
  { slug: "beverages-desserts", label: "Beverages & Desserts" },
];
const CATEGORY_SLUGS = CATEGORIES.map((c) => c.slug);
const FREE_ITEM_LIMIT = 3;
const ACTIVE_ITEM_STATUSES = ["pending", "approved"];

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parsePagination(query, { defaultLimit = 12, maxLimit = 50 } = {}) {
  let page = parseInt(query.page, 10);
  let limit = parseInt(query.limit, 10);
  if (!Number.isFinite(page) || page < 1) page = 1;
  if (!Number.isFinite(limit) || limit < 1) limit = defaultLimit;
  if (limit > maxLimit) limit = maxLimit;
  return { page, limit, skip: (page - 1) * limit };
}

function paginationMeta(total, page, limit) {
  return { total, page, limit, totalPages: Math.max(1, Math.ceil(total / limit)) };
}

// --- Premium / plan rules ---
// Pure check: premium only if plan is premium AND expiry is in the future.
function isPremium(user) {
  if (!user || user.subscriptionPlan !== "premium" || !user.subscriptionExpiresAt) return false;
  return new Date(user.subscriptionExpiresAt).getTime() > Date.now();
}

// Downgrade rule: keep the 3 oldest active items, set the rest to inactive.
async function applyDowngradeRule(vendorId) {
  const oid = toId(vendorId);
  if (!oid) return;
  const menuItems = await getCollection("menuItems");
  const active = await menuItems
    .find({ vendorId: oid, status: { $in: ACTIVE_ITEM_STATUSES } })
    .sort({ createdAt: 1, _id: 1 })
    .toArray();
  const excess = active.slice(FREE_ITEM_LIMIT).map((i) => i._id);
  if (excess.length > 0) {
    await menuItems.updateMany(
      { _id: { $in: excess } },
      { $set: { status: "inactive", updatedAt: new Date() } }
    );
  }
}

// Lazily downgrade an expired premium user (mutates the passed document copy).
async function lazyDowngradeIfExpired(user) {
  if (!user || user.subscriptionPlan !== "premium" || !user.subscriptionExpiresAt) return user;
  if (new Date(user.subscriptionExpiresAt).getTime() > Date.now()) return user;
  const users = await getCollection("users");
  await users.updateOne(
    { _id: user._id },
    { $set: { subscriptionPlan: "free", cancelAtPeriodEnd: false, updatedAt: new Date() } }
  );
  user.subscriptionPlan = "free";
  user.cancelAtPeriodEnd = false;
  await applyDowngradeRule(user._id);
  return user;
}

async function countActiveItems(vendorId) {
  const oid = toId(vendorId);
  if (!oid) return 0;
  const menuItems = await getCollection("menuItems");
  return menuItems.countDocuments({ vendorId: oid, status: { $in: ACTIVE_ITEM_STATUSES } });
}

async function assertPlanLimit(vendorId, user) {
  if (isPremium(user)) return;
  const count = await countActiveItems(vendorId);
  if (count >= FREE_ITEM_LIMIT) {
    throw new AppError(
      403,
      "PLAN_LIMIT_REACHED",
      "Free plan allows up to 3 active items. Upgrade to Premium for unlimited items."
    );
  }
}

// --- Zod validation ---
function parseWithSchema(schema, data) {
  const result = schema.safeParse(data ?? {});
  if (!result.success) {
    const details = {};
    for (const issue of result.error.issues) {
      const field = issue.path.join(".") || "_";
      if (!(field in details)) details[field] = issue.message;
    }
    throw new AppError(400, "VALIDATION_ERROR", "Validation failed.", details);
  }
  return result.data;
}

const profileUpdateSchema = z.object({
  name: z.string().trim().min(1, "Name is required.").max(100).optional(),
  image: z.string().max(2000).nullable().optional(),
  businessName: z.string().trim().max(120).nullable().optional(),
});

const menuItemCreateSchema = z.object({
  itemName: z.string().trim().min(1, "Item name is required.").max(120),
  category: z.enum(CATEGORY_SLUGS, { message: "Invalid category." }),
  description: z.string().trim().min(1, "Description is required.").max(2000),
  price: z.coerce.number().positive("Price must be greater than 0.").max(100000),
  location: z.string().trim().min(1, "Location is required.").max(120),
  images: z.array(z.string().url("Image must be a valid URL.")).min(1, "At least one image is required.").max(4),
});

const menuItemUpdateSchema = z.object({
  itemName: z.string().trim().min(1).max(120).optional(),
  category: z.enum(CATEGORY_SLUGS, { message: "Invalid category." }).optional(),
  description: z.string().trim().min(1).max(2000).optional(),
  price: z.coerce.number().positive("Price must be greater than 0.").max(100000).optional(),
  location: z.string().trim().min(1).max(120).optional(),
  images: z.array(z.string().url("Image must be a valid URL.")).min(1).max(4).optional(),
});

const availabilitySchema = z.object({ available: z.boolean({ message: "available must be a boolean." }) });

const orderCreateSchema = z.object({
  itemId: z.string().trim().min(1, "itemId is required."),
  deliveryDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "deliveryDate must be YYYY-MM-DD.")
    .refine((v) => {
      const [y, m, d] = v.split("-").map(Number);
      const dt = new Date(Date.UTC(y, m - 1, d));
      return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
    }, "deliveryDate is not a valid date."),
  deliveryAddress: z.string().trim().min(5, "Delivery address is required.").max(300),
  message: z.string().max(500).optional().default(""),
});

const adminMenuStatusSchema = z.object({
  status: z.enum(["approved", "rejected", "inactive", "pending"], { message: "Invalid status." }),
});

// --- Serialization for API responses ---
function vendorSummary(v) {
  const doc = Array.isArray(v) ? v[0] : v;
  if (!doc) return null;
  return {
    _id: String(doc._id),
    name: doc.name ?? null,
    businessName: doc.businessName ?? null,
    image: doc.image ?? null,
    isPremium: isPremium(doc),
  };
}

function serializeMenuItem(item) {
  if (!item) return null;
  return {
    _id: String(item._id),
    vendorId: String(item.vendorId),
    itemName: item.itemName,
    category: item.category,
    description: item.description,
    price: item.price,
    location: item.location,
    images: item.images || [],
    status: item.status,
    createdAt: item.createdAt ?? null,
    updatedAt: item.updatedAt ?? null,
    vendor: item.vendor !== undefined ? vendorSummary(item.vendor) : null,
  };
}

function firstOf(value) {
  return Array.isArray(value) ? value[0] || null : value || null;
}

function serializeOrder(order) {
  if (!order) return null;
  const item = firstOf(order.item);
  const customer = firstOf(order.customer);
  const vendor = firstOf(order.vendor);
  return {
    _id: String(order._id),
    itemId: String(order.itemId),
    vendorId: String(order.vendorId),
    customerId: String(order.customerId),
    deliveryDate: order.deliveryDate,
    deliveryAddress: order.deliveryAddress,
    message: order.message ?? "",
    status: order.status,
    statusHistory: order.statusHistory || [],
    createdAt: order.createdAt ?? null,
    updatedAt: order.updatedAt ?? null,
    item: item
      ? {
          _id: String(item._id),
          itemName: item.itemName,
          images: item.images || [],
          price: item.price,
          category: item.category,
        }
      : null,
    customer: customer
      ? { _id: String(customer._id), name: customer.name ?? null, email: customer.email ?? null, image: customer.image ?? null }
      : null,
    vendor: vendor
      ? { _id: String(vendor._id), name: vendor.name ?? null, businessName: vendor.businessName ?? null, image: vendor.image ?? null }
      : null,
  };
}

function serializeTransaction(tx) {
  if (!tx) return null;
  const vendor = firstOf(tx.vendor);
  return {
    _id: String(tx._id),
    vendor: vendor
      ? { _id: String(vendor._id), name: vendor.name ?? null, email: vendor.email ?? null, businessName: vendor.businessName ?? null }
      : { _id: tx.vendorId ? String(tx.vendorId) : null, name: null, email: null, businessName: null },
    vendorId: tx.vendorId ? String(tx.vendorId) : null,
    plan: tx.plan,
    amount: tx.amount,
    currency: tx.currency,
    status: tx.status,
    stripeSessionId: tx.stripeSessionId ?? null,
    stripeSubscriptionId: tx.stripeSubscriptionId ?? null,
    stripeInvoiceId: tx.stripeInvoiceId ?? null,
    createdAt: tx.createdAt ?? null,
  };
}

function todayString() {
  return new Date().toISOString().slice(0, 10);
}

function monthKey(date) {
  const d = new Date(date);
  if (Number.isNaN(d.getTime())) return null;
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
}

async function countByField(collectionName, filter, field) {
  const col = await getCollection(collectionName);
  const rows = await col
    .aggregate([
      { $match: filter },
      { $group: { _id: `$${field}`, count: { $sum: 1 } } },
      { $sort: { _id: 1 } },
    ])
    .toArray();
  return rows.map((r) => ({ [field]: r._id, count: r.count }));
}

async function ordersOverTime(filter) {
  const col = await getCollection("orders");
  const rows = await col
    .aggregate([
      { $match: filter },
      { $group: { _id: { $dateToString: { format: "%Y-%m", date: "$createdAt" } }, count: { $sum: 1 } } },
      { $sort: { _id: 1 } },
    ])
    .toArray();
  return rows
    .filter((r) => r._id)
    .map((r) => ({ month: r._id, count: r.count }));
}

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
    // jose resolves to { payload, protectedHeader } — the claims live on .payload.
    payload = (await jwtVerify(token, getJwks(), {
      ...(AUTH_ISSUER ? { issuer: AUTH_ISSUER } : {}),
      ...(AUTH_AUDIENCE ? { audience: AUTH_AUDIENCE } : {}),
    })).payload;
  } catch (err) {
    if (err instanceof AppError) throw err;
    console.error("[auth] JWT verification failed:", err?.code || err?.name || err?.message);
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
  await lazyDowngradeIfExpired(user);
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
      await lazyDowngradeIfExpired(user);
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
  const parsed = parseWithSchema(profileUpdateSchema, req.body || {});
  const updates = {};
  if (parsed.name !== undefined) updates.name = parsed.name;
  if (parsed.image !== undefined) updates.image = parsed.image;
  // businessName is vendor-only; other roles have it stripped.
  if (parsed.businessName !== undefined && req.user.role === "vendor") {
    updates.businessName = parsed.businessName;
  }
  // role / isBlocked / subscriptionPlan / email etc. are ignored by the schema.
  if (Object.keys(updates).length === 0) {
    return res.json({ data: req.user });
  }
  const users = await getCollection("users");
  updates.updatedAt = new Date();
  await users.updateOne({ _id: req.dbUser._id }, { $set: updates });
  const updated = await findUserById(req.user._id);
  res.json({ data: sanitizeUser(updated) });
}));

// ===== ROUTES: PUBLIC =====
// Lookup that matches users whether their _id is stored as ObjectId or string.
function menuVendorLookup() {
  return {
    $lookup: {
      from: "users",
      let: { vid: { $toString: "$vendorId" } },
      pipeline: [
        { $match: { $expr: { $eq: [{ $toString: "$_id" }, "$$vid"] } } },
        {
          $project: {
            _id: 1,
            name: 1,
            businessName: 1,
            image: 1,
            subscriptionPlan: 1,
            subscriptionExpiresAt: 1,
          },
        },
      ],
      as: "vendor",
    },
  };
}

app.get("/api/categories", asyncHandler(async (req, res) => {
  const menuItems = await getCollection("menuItems");
  const data = await Promise.all(
    CATEGORIES.map(async ({ slug, label }) => ({
      slug,
      label,
      count: await menuItems.countDocuments({ status: "approved", category: slug }),
    }))
  );
  res.json({ data });
}));

const menuListQuerySchema = z.object({
  search: z.string().trim().max(200).optional(),
  category: z.enum(CATEGORY_SLUGS, { message: "Invalid category." }).optional(),
  location: z.string().trim().max(120).optional(),
  minPrice: z.coerce.number().min(0).optional(),
  maxPrice: z.coerce.number().min(0).optional(),
  vendorId: z.string().trim().optional(),
  sort: z.enum(["newest", "price_asc", "price_desc"]).default("newest"),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(1000).default(12),
});

app.get("/api/menu-items", asyncHandler(async (req, res) => {
  const q = parseWithSchema(menuListQuerySchema, req.query);
  if (q.minPrice !== undefined && q.maxPrice !== undefined && q.minPrice > q.maxPrice) {
    throw new AppError(400, "VALIDATION_ERROR", "Validation failed.", {
      minPrice: "minPrice must be less than or equal to maxPrice.",
    });
  }
  const filter = { status: "approved" };
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: "i" };
    filter.$or = [{ itemName: rx }, { description: rx }, { location: rx }];
  }
  if (q.category) filter.category = q.category;
  if (q.location) filter.location = { $regex: `^${escapeRegex(q.location)}$`, $options: "i" };
  if (q.minPrice !== undefined || q.maxPrice !== undefined) {
    filter.price = {};
    if (q.minPrice !== undefined) filter.price.$gte = q.minPrice;
    if (q.maxPrice !== undefined) filter.price.$lte = q.maxPrice;
  }
  if (q.vendorId) filter.vendorId = requireId(q.vendorId);

  const sort =
    q.sort === "price_asc" ? { price: 1 } : q.sort === "price_desc" ? { price: -1 } : { createdAt: -1 };
  const { page, limit, skip } = parsePagination({ page: q.page, limit: q.limit });

  const menuItems = await getCollection("menuItems");
  const total = await menuItems.countDocuments(filter);
  const items = await menuItems
    .aggregate([{ $match: filter }, menuVendorLookup(), { $sort: sort }, { $skip: skip }, { $limit: limit }])
    .toArray();

  res.json({ data: items.map(serializeMenuItem), meta: paginationMeta(total, page, limit) });
}));

app.get("/api/menu-items/featured", asyncHandler(async (req, res) => {
  const q = parseWithSchema(
    z.object({ limit: z.coerce.number().int().min(1).max(1000).default(8) }),
    req.query
  );
  const menuItems = await getCollection("menuItems");
  const items = await menuItems
    .aggregate([
      { $match: { status: "approved" } },
      menuVendorLookup(),
      { $sort: { createdAt: -1 } },
    ])
    .toArray();
  // Premium vendors' items first, then newest.
  items.sort((a, b) => {
    const pa = isPremium(firstOf(a.vendor)) ? 1 : 0;
    const pb = isPremium(firstOf(b.vendor)) ? 1 : 0;
    if (pa !== pb) return pb - pa;
    return new Date(b.createdAt || 0) - new Date(a.createdAt || 0);
  });
  res.json({ data: items.slice(0, Math.min(q.limit, 50)).map(serializeMenuItem) });
}));

app.get("/api/menu-items/locations", asyncHandler(async (req, res) => {
  const menuItems = await getCollection("menuItems");
  const rows = await menuItems
    .aggregate([
      { $match: { status: "approved" } },
      { $group: { _id: "$location" } },
      { $sort: { _id: 1 } },
    ])
    .toArray();
  res.json({ data: rows.map((r) => r._id).filter((v) => typeof v === "string" && v.length > 0) });
}));

app.get("/api/menu-items/:id", optionalAuth, asyncHandler(async (req, res) => {
  const oid = requireId(req.params.id);
  const menuItems = await getCollection("menuItems");
  const item = await menuItems.findOne({ _id: oid });
  if (!item) throw new AppError(404, "NOT_FOUND", "Menu item not found.");
  if (item.status !== "approved") {
    const isOwner = req.user && String(item.vendorId) === req.user._id;
    const isAdmin = req.user && req.user.role === "admin";
    if (!isOwner && !isAdmin) {
      // Never leak pending/rejected/inactive items to the public.
      throw new AppError(404, "NOT_FOUND", "Menu item not found.");
    }
  }
  const vendor = await findUserById(String(item.vendorId));
  res.json({ data: serializeMenuItem({ ...item, vendor }) });
}));

// ===== ROUTES: IMAGE UPLOAD (ImgBB, Catbox fallback) =====
const ALLOWED_IMAGE_TYPES = ["image/jpeg", "image/png", "image/webp"];
// 4 MB stays safely under Vercel's ~4.5 MB serverless request-body limit.
const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
const UPLOAD_TIMEOUT_MS = 20000;
const imageUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_IMAGE_BYTES },
  fileFilter(req, file, cb) {
    if (ALLOWED_IMAGE_TYPES.includes(file.mimetype)) return cb(null, true);
    cb(
      new AppError(400, "VALIDATION_ERROR", "Validation failed.", {
        image: "Only JPEG, PNG or WebP images are allowed.",
      })
    );
  },
});

function uploadSingleImage(req, res, next) {
  imageUpload.single("image")(req, res, (err) => {
    if (!err) return next();
    if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
      return next(
        new AppError(400, "VALIDATION_ERROR", "Validation failed.", { image: "Image must be at most 4 MB." })
      );
    }
    if (err instanceof multer.MulterError) {
      return next(
        new AppError(400, "VALIDATION_ERROR", "Validation failed.", { image: "Invalid image upload." })
      );
    }
    next(err);
  });
}

async function uploadToImgBB(req) {
  const apiKey = process.env.IMGBB_API_KEY;
  if (!apiKey) throw new Error("IMGBB_API_KEY is not configured");
  const form = new FormData();
  form.append(
    "image",
    new Blob([req.file.buffer], { type: req.file.mimetype }),
    req.file.originalname || "image"
  );
  const upstream = await fetch(`https://api.imgbb.com/1/upload?key=${encodeURIComponent(apiKey)}`, {
    method: "POST",
    body: form,
    signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS),
  });
  const result = await upstream.json().catch(() => null);
  if (!upstream.ok || !result?.data?.url) {
    throw new Error(`ImgBB upload failed with status ${upstream.status}`);
  }
  return result.data.url;
}

// Fallback used only when ImgBB is unreachable/failing (e.g. its API hangs
// and returns a 503 maintenance page): keep uploads working via Catbox.
async function uploadToCatbox(req) {
  const form = new FormData();
  form.append("reqtype", "fileupload");
  form.append(
    "fileToUpload",
    new Blob([req.file.buffer], { type: req.file.mimetype }),
    req.file.originalname || "image"
  );
  const upstream = await fetch("https://catbox.moe/user/api.php", {
    method: "POST",
    body: form,
    signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS),
  });
  const text = (await upstream.text()).trim();
  if (!upstream.ok || !/^https:\/\/files\.catbox\.moe\//.test(text)) {
    throw new Error(`Catbox upload failed with status ${upstream.status}: ${text.slice(0, 120)}`);
  }
  return text;
}

app.post("/api/upload", requireAuth, uploadSingleImage, asyncHandler(async (req, res) => {
  if (!req.file) {
    throw new AppError(400, "VALIDATION_ERROR", "Validation failed.", { image: "Image file is required." });
  }
  try {
    const url = await uploadToImgBB(req);
    return res.json({ data: { url } });
  } catch (err) {
    console.error("[upload] ImgBB failed, trying Catbox fallback:", err?.message || err);
  }
  try {
    const url = await uploadToCatbox(req);
    return res.json({ data: { url } });
  } catch (err) {
    console.error("[upload] Catbox fallback failed:", err?.message || err);
  }
  throw new AppError(502, "UPLOAD_FAILED", "Image upload failed. Please try again.");
}));

// ===== ROUTES: VENDOR MENU ITEMS =====
async function getOwnedMenuItem(req) {
  const oid = requireId(req.params.id);
  const menuItems = await getCollection("menuItems");
  const item = await menuItems.findOne({ _id: oid });
  if (!item) throw new AppError(404, "NOT_FOUND", "Menu item not found.");
  if (String(item.vendorId) !== req.user._id) {
    throw new AppError(403, "FORBIDDEN", "You do not own this menu item.");
  }
  return item;
}

function serializeOwnMenuItem(req, item) {
  return serializeMenuItem({ ...item, vendor: req.dbUser });
}

app.get("/api/vendor/menu-items", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const q = parseWithSchema(
    z.object({
      search: z.string().trim().max(200).optional(),
      status: z.enum(["pending", "approved", "rejected", "inactive"]).optional(),
      page: z.coerce.number().int().min(1).default(1),
      limit: z.coerce.number().int().min(1).max(1000).default(12),
    }),
    req.query
  );
  const filter = { vendorId: requireId(req.user._id) };
  if (q.status) filter.status = q.status;
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: "i" };
    filter.$or = [{ itemName: rx }, { description: rx }, { location: rx }];
  }
  const { page, limit, skip } = parsePagination({ page: q.page, limit: q.limit });
  const menuItems = await getCollection("menuItems");
  const total = await menuItems.countDocuments(filter);
  const items = await menuItems.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray();
  res.json({
    data: items.map((i) => serializeOwnMenuItem(req, i)),
    meta: paginationMeta(total, page, limit),
  });
}));

app.get("/api/vendor/menu-items/:id", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const item = await getOwnedMenuItem(req);
  res.json({ data: serializeOwnMenuItem(req, item) });
}));

app.post("/api/vendor/menu-items", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const parsed = parseWithSchema(menuItemCreateSchema, req.body || {});
  const vendorOid = requireId(req.user._id);
  await assertPlanLimit(vendorOid, req.dbUser);
  const now = new Date();
  const doc = {
    vendorId: vendorOid,
    itemName: parsed.itemName,
    category: parsed.category,
    description: parsed.description,
    price: parsed.price,
    location: parsed.location,
    images: parsed.images,
    status: "pending",
    createdAt: now,
    updatedAt: now,
  };
  const menuItems = await getCollection("menuItems");
  const { insertedId } = await menuItems.insertOne(doc);
  const created = await menuItems.findOne({ _id: insertedId });
  res.status(201).json({ data: serializeOwnMenuItem(req, created) });
}));

app.patch("/api/vendor/menu-items/:id", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const parsed = parseWithSchema(menuItemUpdateSchema, req.body || {});
  const item = await getOwnedMenuItem(req);
  if (Object.keys(parsed).length === 0) {
    return res.json({ data: serializeOwnMenuItem(req, item) });
  }
  const updates = { ...parsed, updatedAt: new Date() };
  if (item.status === "rejected") {
    // Resubmitting a rejected item sends it back to pending, plan limit applies.
    await assertPlanLimit(requireId(req.user._id), req.dbUser);
    updates.status = "pending";
  }
  const menuItems = await getCollection("menuItems");
  await menuItems.updateOne({ _id: item._id }, { $set: updates });
  const updated = await menuItems.findOne({ _id: item._id });
  res.json({ data: serializeOwnMenuItem(req, updated) });
}));

app.patch(
  "/api/vendor/menu-items/:id/availability",
  requireAuth,
  requireRole("vendor"),
  asyncHandler(async (req, res) => {
    const { available } = parseWithSchema(availabilitySchema, req.body || {});
    const item = await getOwnedMenuItem(req);
    const menuItems = await getCollection("menuItems");
    if (available) {
      if (item.status === "approved") return res.json({ data: serializeOwnMenuItem(req, item) });
      if (item.status !== "inactive") {
        throw new AppError(409, "INVALID_STATE", "Only an inactive item can be made available.");
      }
      await assertPlanLimit(requireId(req.user._id), req.dbUser);
      await menuItems.updateOne(
        { _id: item._id },
        { $set: { status: "approved", updatedAt: new Date() } }
      );
    } else {
      if (item.status === "inactive") return res.json({ data: serializeOwnMenuItem(req, item) });
      if (item.status !== "approved") {
        throw new AppError(409, "INVALID_STATE", "Only an approved item can be made unavailable.");
      }
      await menuItems.updateOne(
        { _id: item._id },
        { $set: { status: "inactive", updatedAt: new Date() } }
      );
    }
    const updated = await menuItems.findOne({ _id: item._id });
    res.json({ data: serializeOwnMenuItem(req, updated) });
  })
);

app.delete("/api/vendor/menu-items/:id", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const item = await getOwnedMenuItem(req);
  const orders = await getCollection("orders");
  const activeOrders = await orders.countDocuments({
    itemId: item._id,
    status: { $in: ["pending", "accepted"] },
  });
  if (activeOrders > 0) {
    throw new AppError(409, "HAS_ACTIVE_ORDERS", "This item has active orders and cannot be deleted.");
  }
  const menuItems = await getCollection("menuItems");
  await menuItems.deleteOne({ _id: item._id });
  res.json({ data: { _id: String(item._id), deleted: true } });
}));

// ===== ROUTES: ORDERS =====
function lookupByIdString(from, localField, as, project) {
  return {
    $lookup: {
      from,
      let: { lid: { $toString: localField } },
      pipeline: [
        { $match: { $expr: { $eq: [{ $toString: "$_id" }, "$$lid"] } } },
        { $project: project },
      ],
      as,
    },
  };
}

function orderLookupStages() {
  return [
    lookupByIdString("menuItems", "$itemId", "item", {
      _id: 1,
      itemName: 1,
      images: 1,
      price: 1,
      category: 1,
    }),
    lookupByIdString("users", "$customerId", "customer", { _id: 1, name: 1, email: 1, image: 1 }),
    lookupByIdString("users", "$vendorId", "vendor", {
      _id: 1,
      name: 1,
      businessName: 1,
      image: 1,
    }),
  ];
}

async function findPopulatedOrder(oid) {
  const orders = await getCollection("orders");
  const rows = await orders.aggregate([{ $match: { _id: oid } }, ...orderLookupStages()]).toArray();
  return rows[0] || null;
}

async function listPopulatedOrders(filter, page, limit) {
  const orders = await getCollection("orders");
  const total = await orders.countDocuments(filter);
  const rows = await orders
    .aggregate([
      { $match: filter },
      ...orderLookupStages(),
      { $sort: { createdAt: -1 } },
      { $skip: (page - 1) * limit },
      { $limit: limit },
    ])
    .toArray();
  return { rows, total };
}

async function getOrderOr404(req) {
  const oid = requireId(req.params.id);
  const orders = await getCollection("orders");
  const order = await orders.findOne({ _id: oid });
  if (!order) throw new AppError(404, "NOT_FOUND", "Order not found.");
  return order;
}

const orderListQuerySchema = z.object({
  status: z.enum(["pending", "accepted", "rejected", "cancelled"]).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(1000).default(12),
});

app.post("/api/orders", requireAuth, asyncHandler(async (req, res) => {
  if (req.user.role === "vendor") {
    throw new AppError(403, "VENDORS_CANNOT_ORDER", "Vendors cannot place orders.");
  }
  if (req.user.role !== "customer") {
    throw new AppError(403, "FORBIDDEN", "Only customers can place orders.");
  }
  const parsed = parseWithSchema(orderCreateSchema, req.body || {});
  const itemOid = requireId(parsed.itemId);
  const menuItems = await getCollection("menuItems");
  const item = await menuItems.findOne({ _id: itemOid });
  if (!item || item.status !== "approved") {
    throw new AppError(404, "NOT_FOUND", "Menu item not found.");
  }
  const customerOid = requireId(req.user._id);
  if (String(item.vendorId) === req.user._id) {
    throw new AppError(403, "FORBIDDEN", "You cannot order your own item.");
  }
  if (parsed.deliveryDate < todayString()) {
    throw new AppError(400, "VALIDATION_ERROR", "Validation failed.", {
      deliveryDate: "Delivery date must be today or later.",
    });
  }
  const orders = await getCollection("orders");
  const duplicate = await orders.findOne({
    customerId: customerOid,
    itemId: itemOid,
    deliveryDate: parsed.deliveryDate,
    status: { $in: ["pending", "accepted"] },
  });
  if (duplicate) {
    throw new AppError(409, "DUPLICATE_ORDER", "You already have an active order for this item on this date.");
  }
  const now = new Date();
  const doc = {
    itemId: itemOid,
    vendorId: toId(item.vendorId) || item.vendorId,
    customerId: customerOid,
    deliveryDate: parsed.deliveryDate,
    deliveryAddress: parsed.deliveryAddress,
    message: parsed.message || "",
    status: "pending",
    statusHistory: [{ status: "pending", at: now }],
    createdAt: now,
    updatedAt: now,
  };
  const { insertedId } = await orders.insertOne(doc);
  const created = await findPopulatedOrder(insertedId);
  res.status(201).json({ data: serializeOrder(created) });
}));

app.get("/api/orders/mine", requireAuth, requireRole("customer"), asyncHandler(async (req, res) => {
  const q = parseWithSchema(orderListQuerySchema, req.query);
  const { page, limit } = parsePagination({ page: q.page, limit: q.limit });
  const filter = { customerId: requireId(req.user._id) };
  if (q.status) filter.status = q.status;
  const { rows, total } = await listPopulatedOrders(filter, page, limit);
  res.json({ data: rows.map(serializeOrder), meta: paginationMeta(total, page, limit) });
}));

app.get("/api/orders/:id", requireAuth, asyncHandler(async (req, res) => {
  const order = await getOrderOr404(req);
  const isOwnerCustomer = req.user.role === "customer" && String(order.customerId) === req.user._id;
  if (!isOwnerCustomer && req.user.role !== "admin") {
    throw new AppError(403, "FORBIDDEN", "You do not have permission to view this order.");
  }
  const populated = await findPopulatedOrder(order._id);
  res.json({ data: serializeOrder(populated) });
}));

app.patch("/api/orders/:id/cancel", requireAuth, requireRole("customer"), asyncHandler(async (req, res) => {
  const order = await getOrderOr404(req);
  if (String(order.customerId) !== req.user._id) {
    throw new AppError(403, "FORBIDDEN", "You can only cancel your own orders.");
  }
  if (order.status !== "pending") {
    throw new AppError(409, "INVALID_STATE", "Only a pending order can be cancelled.");
  }
  const now = new Date();
  const orders = await getCollection("orders");
  await orders.updateOne(
    { _id: order._id },
    {
      $set: { status: "cancelled", updatedAt: now },
      $push: { statusHistory: { status: "cancelled", at: now } },
    }
  );
  const updated = await findPopulatedOrder(order._id);
  res.json({ data: serializeOrder(updated) });
}));

app.get("/api/vendor/orders", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const q = parseWithSchema(orderListQuerySchema, req.query);
  const { page, limit } = parsePagination({ page: q.page, limit: q.limit });
  const filter = { vendorId: requireId(req.user._id) };
  if (q.status) filter.status = q.status;
  const { rows, total } = await listPopulatedOrders(filter, page, limit);
  res.json({ data: rows.map(serializeOrder), meta: paginationMeta(total, page, limit) });
}));

app.get("/api/vendor/orders/:id", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const order = await getOrderOr404(req);
  if (String(order.vendorId) !== req.user._id) {
    throw new AppError(403, "FORBIDDEN", "You do not have permission to view this order.");
  }
  const populated = await findPopulatedOrder(order._id);
  res.json({ data: serializeOrder(populated) });
}));

async function vendorTransitionOrder(req, res, newStatus) {
  const order = await getOrderOr404(req);
  if (String(order.vendorId) !== req.user._id) {
    throw new AppError(403, "FORBIDDEN", "You can only act on orders for your own items.");
  }
  if (order.status !== "pending") {
    throw new AppError(409, "INVALID_STATE", "Only a pending order can be accepted or rejected.");
  }
  const now = new Date();
  const orders = await getCollection("orders");
  await orders.updateOne(
    { _id: order._id },
    {
      $set: { status: newStatus, updatedAt: now },
      $push: { statusHistory: { status: newStatus, at: now } },
    }
  );
  const updated = await findPopulatedOrder(order._id);
  res.json({ data: serializeOrder(updated) });
}

app.patch("/api/vendor/orders/:id/accept", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  await vendorTransitionOrder(req, res, "accepted");
}));

app.patch("/api/vendor/orders/:id/reject", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  await vendorTransitionOrder(req, res, "rejected");
}));

// ===== ROUTES: VENDOR SUBSCRIPTION (Stripe checkout etc.) =====
let stripeClient = null;
function getStripe() {
  const key = process.env.STRIPE_SECRET_KEY;
  if (!key) throw configError("STRIPE_SECRET_KEY");
  if (!stripeClient) stripeClient = new Stripe(key);
  return stripeClient;
}

app.get("/api/vendor/subscription", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const premium = isPremium(req.dbUser);
  const activeItemCount = await countActiveItems(req.user._id);
  res.json({
    data: {
      plan: req.user.subscriptionPlan,
      subscriptionPlan: req.user.subscriptionPlan,
      isPremium: premium,
      expiresAt: req.dbUser.subscriptionExpiresAt ?? null,
      subscriptionExpiresAt: req.dbUser.subscriptionExpiresAt ?? null,
      cancelAtPeriodEnd: Boolean(req.dbUser.cancelAtPeriodEnd),
      activeItemCount,
      activeItemLimit: premium ? null : FREE_ITEM_LIMIT,
    },
  });
}));

app.post("/api/vendor/subscription/checkout", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const priceId = process.env.STRIPE_PREMIUM_PRICE_ID;
  if (!priceId) throw configError("STRIPE_PREMIUM_PRICE_ID");
  if (isPremium(req.dbUser) && !req.dbUser.cancelAtPeriodEnd) {
    throw new AppError(409, "ALREADY_PREMIUM", "You already have an active Premium subscription.");
  }
  const stripe = getStripe();
  let session;
  try {
    session = await stripe.checkout.sessions.create({
      mode: "subscription",
      line_items: [{ price: priceId, quantity: 1 }],
      success_url: `${CLIENT_URL}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${CLIENT_URL}/payment/cancel`,
      // vendorId always comes from the authenticated DB user, never the body.
      client_reference_id: req.user._id,
      metadata: { vendorId: req.user._id },
      ...(req.dbUser.stripeCustomerId
        ? { customer: req.dbUser.stripeCustomerId }
        : { customer_email: req.user.email }),
    });
  } catch (err) {
    console.error("[stripe] checkout session failed:", err?.message || err);
    throw new AppError(502, "STRIPE_ERROR", "Could not create a checkout session. Please try again.");
  }
  res.json({ data: { url: session.url, sessionId: session.id } });
}));

app.get(
  "/api/vendor/subscription/session/:sessionId",
  requireAuth,
  requireRole("vendor"),
  asyncHandler(async (req, res) => {
    const stripe = getStripe();
    let session;
    try {
      session = await stripe.checkout.sessions.retrieve(req.params.sessionId);
    } catch (err) {
      console.error("[stripe] session retrieve failed:", err?.message || err);
      if (err?.code === "resource_missing") {
        throw new AppError(404, "NOT_FOUND", "Checkout session not found.");
      }
      throw new AppError(502, "STRIPE_ERROR", "Could not retrieve the checkout session.");
    }
    const ownerId = session.metadata?.vendorId || session.client_reference_id;
    if (ownerId !== req.user._id) {
      throw new AppError(403, "FORBIDDEN", "This checkout session does not belong to you.");
    }
    // Reconciliation fallback: the webhook is still primary (renewals,
    // cancellations, deletions), but it cannot reach a localhost server, so a
    // paid checkout would never activate Premium in local dev. Here the
    // session is re-retrieved directly from Stripe above (never trusting the
    // redirect), ownership is checked, and only a Stripe-reported "paid"
    // session activates Premium — via the same idempotent helper the webhook
    // uses, so a late webhook delivery cannot double-record the transaction.
    if (session.payment_status === "paid") {
      try {
        await activatePremiumFromCheckoutSession(session);
      } catch (err) {
        console.error("[stripe] session reconciliation failed:", err?.message || err);
      }
    }
    res.json({
      data: {
        id: session.id,
        plan: session.payment_status === "paid" ? "premium" : null,
        status: session.status,
        paymentStatus: session.payment_status,
        payment_status: session.payment_status,
        amount: session.amount_total != null ? session.amount_total / 100 : null,
        amountTotal: session.amount_total ?? null,
        currency: session.currency ?? null,
        customerId:
          typeof session.customer === "string" ? session.customer : session.customer?.id ?? null,
        subscriptionId:
          typeof session.subscription === "string"
            ? session.subscription
            : session.subscription?.id ?? null,
        mode: session.mode,
      },
    });
  })
);

app.post("/api/vendor/subscription/cancel", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const subscriptionId = req.dbUser.stripeSubscriptionId;
  if (!subscriptionId) {
    throw new AppError(409, "NO_ACTIVE_SUBSCRIPTION", "You do not have an active subscription to cancel.");
  }
  const stripe = getStripe();
  try {
    await stripe.subscriptions.update(subscriptionId, { cancel_at_period_end: true });
  } catch (err) {
    console.error("[stripe] subscription cancel failed:", err?.message || err);
    throw new AppError(502, "STRIPE_ERROR", "Could not cancel the subscription. Please try again.");
  }
  const users = await getCollection("users");
  await users.updateOne(
    { _id: req.dbUser._id },
    { $set: { cancelAtPeriodEnd: true, updatedAt: new Date() } }
  );
  const updated = await findUserById(req.user._id);
  res.json({
    data: {
      plan: updated?.subscriptionPlan ?? "premium",
      isPremium: isPremium(updated),
      expiresAt: updated?.subscriptionExpiresAt ?? null,
      cancelAtPeriodEnd: true,
      stripeSubscriptionId: subscriptionId,
    },
  });
}));

// ===== ROUTES: ADMIN =====
app.get("/api/admin/stats", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  const users = await getCollection("users");
  const menuItems = await getCollection("menuItems");
  const transactions = await getCollection("transactions");
  const [totalUsers, totalVendors, totalCustomers, totalMenuItems, pendingMenuItems, totalTransactions] =
    await Promise.all([
      users.countDocuments({}),
      users.countDocuments({ role: "vendor" }),
      users.countDocuments({ role: "customer" }),
      menuItems.countDocuments({}),
      menuItems.countDocuments({ status: "pending" }),
      transactions.countDocuments({}),
    ]);
  const [usersByRole, itemsByStatus] = await Promise.all([
    countByField("users", {}, "role"),
    countByField("menuItems", {}, "status"),
  ]);
  const revenueByMonth = await transactions
    .aggregate([
      { $match: { status: "paid" } },
      {
        $group: {
          _id: { $dateToString: { format: "%Y-%m", date: "$createdAt" } },
          amount: { $sum: "$amount" },
        },
      },
      { $sort: { _id: 1 } },
    ])
    .toArray()
    .then((rows) => rows.filter((r) => r._id).map((r) => ({ month: r._id, amount: r.amount })));
  res.json({
    data: {
      totalUsers,
      totalVendors,
      totalCustomers,
      totalMenuItems,
      pendingMenuItems,
      totalTransactions,
      charts: { usersByRole, itemsByStatus, revenueByMonth },
    },
  });
}));

const adminUsersQuerySchema = z.object({
  search: z.string().trim().max(200).optional(),
  role: z.enum(["vendor", "customer", "admin"]).optional(),
  isBlocked: z.enum(["true", "false"]).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(1000).default(12),
});

app.get("/api/admin/users", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  const q = parseWithSchema(adminUsersQuerySchema, req.query);
  const filter = {};
  if (q.role) filter.role = q.role;
  if (q.isBlocked !== undefined) filter.isBlocked = q.isBlocked === "true";
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: "i" };
    filter.$or = [{ name: rx }, { email: rx }];
  }
  const { page, limit, skip } = parsePagination({ page: q.page, limit: q.limit });
  const users = await getCollection("users");
  const total = await users.countDocuments(filter);
  const rows = await users.find(filter).sort({ createdAt: -1, _id: -1 }).skip(skip).limit(limit).toArray();
  res.json({ data: rows.map(sanitizeUser), meta: paginationMeta(total, page, limit) });
}));

app.get("/api/admin/users/:id", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  requireId(req.params.id);
  const user = await findUserById(req.params.id);
  if (!user) throw new AppError(404, "NOT_FOUND", "User not found.");
  const oid = toId(user._id);
  const menuItems = await getCollection("menuItems");
  const orders = await getCollection("orders");
  const [menuItemCount, orderCount] = await Promise.all([
    menuItems.countDocuments({ vendorId: oid }),
    orders.countDocuments({ $or: [{ customerId: oid }, { vendorId: oid }] }),
  ]);
  res.json({
    data: {
      ...sanitizeUser(user),
      counts: { menuItems: menuItemCount, orders: orderCount },
      menuItemCount,
      orderCount,
    },
  });
}));

async function setUserBlocked(req, res, blocked) {
  requireId(req.params.id);
  if (String(req.params.id) === req.user._id) {
    throw new AppError(403, "FORBIDDEN", "You cannot block yourself.");
  }
  const target = await findUserById(req.params.id);
  if (!target) throw new AppError(404, "NOT_FOUND", "User not found.");
  if (target.role === "admin") {
    throw new AppError(403, "FORBIDDEN", "Admins cannot be blocked or unblocked.");
  }
  const users = await getCollection("users");
  await users.updateOne({ _id: target._id }, { $set: { isBlocked: blocked, updatedAt: new Date() } });
  const updated = await findUserById(req.params.id);
  res.json({ data: sanitizeUser(updated) });
}

app.patch("/api/admin/users/:id/block", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  await setUserBlocked(req, res, true);
}));

app.patch("/api/admin/users/:id/unblock", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  await setUserBlocked(req, res, false);
}));

const adminMenuItemsQuerySchema = z.object({
  search: z.string().trim().max(200).optional(),
  status: z.enum(["pending", "approved", "rejected", "inactive"]).optional(),
  category: z.enum(CATEGORY_SLUGS, { message: "Invalid category." }).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(1000).default(12),
});

app.get("/api/admin/menu-items", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  const q = parseWithSchema(adminMenuItemsQuerySchema, req.query);
  const filter = {};
  if (q.status) filter.status = q.status;
  if (q.category) filter.category = q.category;
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: "i" };
    filter.$or = [{ itemName: rx }, { description: rx }, { location: rx }];
  }
  const { page, limit, skip } = parsePagination({ page: q.page, limit: q.limit });
  const menuItems = await getCollection("menuItems");
  const total = await menuItems.countDocuments(filter);
  const rows = await menuItems
    .aggregate([{ $match: filter }, menuVendorLookup(), { $sort: { createdAt: -1 } }, { $skip: skip }, { $limit: limit }])
    .toArray();
  res.json({ data: rows.map(serializeMenuItem), meta: paginationMeta(total, page, limit) });
}));

app.patch("/api/admin/menu-items/:id/status", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  const { status } = parseWithSchema(adminMenuStatusSchema, req.body || {});
  const oid = requireId(req.params.id);
  const menuItems = await getCollection("menuItems");
  const item = await menuItems.findOne({ _id: oid });
  if (!item) throw new AppError(404, "NOT_FOUND", "Menu item not found.");
  await menuItems.updateOne({ _id: oid }, { $set: { status, updatedAt: new Date() } });
  const updated = await menuItems.findOne({ _id: oid });
  const vendor = await findUserById(String(updated.vendorId));
  res.json({ data: serializeMenuItem({ ...updated, vendor }) });
}));

app.delete("/api/admin/menu-items/:id", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  const oid = requireId(req.params.id);
  const menuItems = await getCollection("menuItems");
  const item = await menuItems.findOne({ _id: oid });
  if (!item) throw new AppError(404, "NOT_FOUND", "Menu item not found.");
  const orders = await getCollection("orders");
  const activeOrders = await orders.countDocuments({
    itemId: oid,
    status: { $in: ["pending", "accepted"] },
  });
  if (activeOrders > 0) {
    throw new AppError(409, "HAS_ACTIVE_ORDERS", "This item has active orders and cannot be deleted.");
  }
  await menuItems.deleteOne({ _id: oid });
  res.json({ data: { _id: String(oid), deleted: true } });
}));

const adminTransactionsQuerySchema = z.object({
  status: z.enum(["paid", "failed", "refunded"]).optional(),
  search: z.string().trim().max(200).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(1000).default(12),
});

app.get("/api/admin/transactions", requireAuth, requireRole("admin"), asyncHandler(async (req, res) => {
  const q = parseWithSchema(adminTransactionsQuerySchema, req.query);
  const { page, limit, skip } = parsePagination({ page: q.page, limit: q.limit });
  const match = {};
  if (q.status) match.status = q.status;
  const lookup = lookupByIdString("users", "$vendorId", "vendor", {
    _id: 1,
    name: 1,
    email: 1,
    businessName: 1,
  });
  const stages = [{ $match: match }, lookup];
  if (q.search) {
    const rx = { $regex: escapeRegex(q.search), $options: "i" };
    stages.push({ $match: { $or: [{ "vendor.name": rx }, { "vendor.email": rx }] } });
  }
  const transactions = await getCollection("transactions");
  const countRows = await transactions.aggregate([...stages, { $count: "total" }]).toArray();
  const total = countRows[0]?.total || 0;
  const rows = await transactions
    .aggregate([...stages, { $sort: { createdAt: -1 } }, { $skip: skip }, { $limit: limit }])
    .toArray();
  res.json({ data: rows.map(serializeTransaction), meta: paginationMeta(total, page, limit) });
}));

// ===== ROUTES: DASHBOARD STATS =====
app.get("/api/vendor/stats", requireAuth, requireRole("vendor"), asyncHandler(async (req, res) => {
  const vendorOid = requireId(req.user._id);
  const menuItems = await getCollection("menuItems");
  const orders = await getCollection("orders");
  const [totalItems, pendingOrders, acceptedOrders] = await Promise.all([
    menuItems.countDocuments({ vendorId: vendorOid }),
    orders.countDocuments({ vendorId: vendorOid, status: "pending" }),
    orders.countDocuments({ vendorId: vendorOid, status: "accepted" }),
  ]);
  const activeItems = await countActiveItems(vendorOid);
  const [itemsByStatus, ordersByStatus, ordersOverTimeData] = await Promise.all([
    countByField("menuItems", { vendorId: vendorOid }, "status"),
    countByField("orders", { vendorId: vendorOid }, "status"),
    ordersOverTime({ vendorId: vendorOid }),
  ]);
  res.json({
    data: {
      totalItems,
      activeItems,
      pendingOrders,
      acceptedOrders,
      plan: req.user.subscriptionPlan,
      subscriptionPlan: req.user.subscriptionPlan,
      isPremium: isPremium(req.dbUser),
      charts: {
        itemsByStatus,
        ordersByStatus,
        ordersOverTime: ordersOverTimeData,
      },
    },
  });
}));

app.get("/api/customer/stats", requireAuth, requireRole("customer"), asyncHandler(async (req, res) => {
  const customerOid = requireId(req.user._id);
  const orders = await getCollection("orders");
  const statuses = ["pending", "accepted", "rejected", "cancelled"];
  const counts = {};
  let total = 0;
  await Promise.all(
    statuses.map(async (status) => {
      counts[status] = await orders.countDocuments({ customerId: customerOid, status });
      total += counts[status];
    })
  );
  const overTime = await ordersOverTime({ customerId: customerOid });
  res.json({
    data: {
      total,
      pending: counts.pending,
      accepted: counts.accepted,
      rejected: counts.rejected,
      cancelled: counts.cancelled,
      charts: {
        byStatus: statuses.map((status) => ({ status, count: counts[status] })),
        overTime,
      },
    },
  });
}));

// ===== END OF ROUTES =====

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
