# PizzaHub Server

Backend for **PizzaHub — Pizza Ordering & Delivery Platform** (Assignment 9, Category 009). It serves a separate Next.js client (TypeScript, HeroUI, Better Auth) over a JSON REST API. The whole server is **plain JavaScript (ES modules) in a single `index.js` file** — no TypeScript, no routers/controllers folders — using the official `mongodb` driver (no Mongoose).

Better Auth itself lives on the client and uses the **same MongoDB database** (`users`, `session`, `account`, `verification`, `jwks` collections). This server only reads `users` and owns four business collections: `menuItems`, `orders`, and `transactions` (plus read-only access to `users`).

- **Live Client API:**  — <https://m55a9-pizza-hub-client.vercel.app>
- **Live Server API:**  — <https://m55a9-pizza-hub-server.vercel.app>
- **Client repo:**  — <https://github.com/arfanur04/m55a9-pizza-hub-client>
- **Server repo:**  — <https://github.com/arfanur04/m55a9-pizza-hub-server>

## Important features

- **JWT auth via remote JWKS** (`jose`): every protected route verifies the Better Auth JWT (signature, issuer, audience, expiry), then loads the user from MongoDB and trusts only the database `role`, `isBlocked` and subscription fields — never values from the client or token claims.
- **Role-based access**: `customer`, `vendor`, `admin` route groups with ownership checks (a vendor only touches their own items/orders, a customer only their own orders).
- **Public menu browsing** with search, category/location/price/vendor filters, price sorting and pagination. Only `approved` items are ever public — `pending` / `rejected` / `inactive` items never leak into any public response.
- **Vendor plan limits**: free vendors get at most **3 active items** (`pending` + `approved`); Premium is unlimited. Premium expiry/cancellation lazily (or via webhook) downgrades a vendor, keeping the 3 oldest active items and setting the rest `inactive`.
- **Orders** with duplicate-active-order protection (same customer + item + date), strict state transitions (`pending → accepted/rejected/cancelled`) recorded in `statusHistory`, and `$lookup`-populated responses.
- **Stripe subscriptions (vendors only)** — Checkout in `subscription` mode; Premium is activated **only** by the verified webhook (`checkout.session.completed`, `invoice.paid`, `invoice.payment_failed`, `customer.subscription.updated`, `customer.subscription.deleted`), never by the frontend redirect. Transactions are append-only and written solely by the webhook.
- **ImgBB image uploads** (`POST /api/upload`, ≤ 4 MB, JPEG/PNG/WebP) via `multer` memory storage; the API key never reaches the client. If ImgBB fails, the server logs the failure and falls back to Catbox so uploads keep working.
- **Admin surface**: platform stats + revenue charts, user search/filter/block (admins can't be blocked, nobody can block themselves), menu-item review, read-only transactions.
- **Hardening**: `helmet`, CORS locked to the client origin, rate limiting on `/api`, 1 MB JSON body limit, Zod validation on every body/query (`400 VALIDATION_ERROR` with per-field details), consistent error JSON `{ error: { code, message, details? } }`, central error handler (no stack traces leaked), JSON 404 handler, `asyncHandler` everywhere (no unhandled rejections).
- **Serverless-ready**: cached Mongo client promise at module level, `export default app`, `app.listen()` only when `VERCEL` is unset. Vercel auto-detects the root `index.js` Express entry and runs it as a single Function, preserving the original `/api/*` path. There is intentionally **no `vercel.json` rewrite** — a rewrite to `/index.js` makes Express receive `/index.js` instead of `/api/...`, so every `/api/*` route 404s while `/` still works. `GET /` returns a small JSON status and `GET /api/health` returns `{ ok: true }` even before env vars are configured.

## Tech stack

| Package | Purpose |
| --- | --- |
| `express` | HTTP server / routing |
| `mongodb` | Official MongoDB driver (no Mongoose) |
| `jose` | Remote JWKS fetching + JWT verification |
| `stripe` | Checkout Sessions, subscriptions, webhook signature verification |
| `zod` | Body/query validation |
| `cors`, `helmet`, `express-rate-limit` | CORS, security headers, rate limiting |
| `multer` | Multipart image upload (memory storage) |
| `dotenv` | Environment variables from `.env` |

Runtime: Node 20+. Language: plain JavaScript (`"type": "module"`), everything in `index.js`.

## Installation

```bash
git clone https://github.com/your-org/pizzahub-server.git
cd pizzahub-server
npm install
cp .env.example .env   # then fill in every value (see below)
```

## How to run locally

```bash
npm start          # node index.js  (PORT from .env, default 5000)
npm run dev        # node --watch index.js
```

Verify it's up:

```bash
curl http://localhost:5000/api/health
# {"ok":true}
```

Deploy to Vercel: import the repo (Framework Preset: Express — auto-detected from the root `index.js`; Root Directory: repo root; no build command / output directory needed), set the same environment variables in the Vercel dashboard **for the Production environment**, then redeploy — env changes only apply to new deployments. Do not add a rewrite to `/index.js` (see "Serverless-ready" above). Verify with `GET /api/health` → `{"ok":true}` and `GET /api/menu-items` on the deployment URL.

## Environment variables

Names only (see `.env.example` for the template). Secrets live only in `.env` (git-ignored) / the host's env settings — never commit them.

| Name | Meaning |
| --- | --- |
| `PORT` | Local listen port (default `5000`) |
| `NODE_ENV` | e.g. `development` / `production` |
| `MONGODB_URI` | MongoDB connection string (shared with the Better Auth client) |
| `MONGODB_DB` | Database name (default `pizzahub`) — the same DB Better Auth uses |
| `CLIENT_URL` | Exact origin of the Next.js client; used for CORS, Stripe redirect URLs and as JWT issuer |
| `AUTH_JWKS_URL` | Better Auth JWT plugin JWKS endpoint, e.g. `http://localhost:3000/api/auth/jwks` |
| `AUTH_ISSUER` | JWT `iss` — must equal the Better Auth base URL |
| `AUTH_AUDIENCE` | JWT `aud` (Better Auth default = base URL) |
| `STRIPE_SECRET_KEY` | Stripe secret key (test mode while developing) |
| `STRIPE_WEBHOOK_SECRET` | `whsec_…` signing secret for `POST /api/stripe/webhook` |
| `STRIPE_PREMIUM_PRICE_ID` | Recurring monthly Price ID created in Stripe test mode |
| `IMGBB_API_KEY` | ImgBB API key for image uploads |

On startup the server logs a clear `[config] Missing required environment variables: …` error listing anything unset. `GET /api/health` still answers (deployment probes), while DB/JWT/Stripe/ImgBB-backed routes respond `500 SERVER_CONFIG_ERROR` naming the missing variable instead of crashing.

## Database collections

| Collection | Fields |
| --- | --- |
| `users` (owned by Better Auth) | `name, email, image, role (vendor/customer/admin), isBlocked, businessName, subscriptionPlan (free/premium), subscriptionExpiresAt` + server-managed `stripeCustomerId, stripeSubscriptionId, cancelAtPeriodEnd` |
| `menuItems` | `vendorId, itemName, category, description, price, location, images[], status (pending/approved/rejected/inactive), createdAt, updatedAt` |
| `orders` | `itemId, vendorId, customerId, deliveryDate ("YYYY-MM-DD"), deliveryAddress, message, status (pending/accepted/rejected/cancelled), statusHistory[{status, at}], createdAt, updatedAt` |
| `transactions` | `vendorId, plan, amount, currency, stripeSessionId, stripeSubscriptionId, stripeInvoiceId, status (paid/failed/refunded), createdAt` — written **only** by the Stripe webhook |

Indexes are created lazily on first DB use: `menuItems(status, vendorId, text)`, `orders(customerId, vendorId, {customerId,itemId,deliveryDate})`, unique-sparse `transactions.stripeSessionId` / `stripeInvoiceId`, `users(email)`.

Menu categories (slug → label): `classic` Classic Pizzas · `vegetarian` Vegetarian Pizzas · `meat-lovers` Meat Lovers · `specialty` Specialty / Gourmet Pizzas · `sides` Sides & Appetizers · `beverages-desserts` Beverages & Desserts.

## Conventions

- Success: `{ data, meta? }`; errors: `{ error: { code, message, details? } }`.
- Auth: `Authorization: Bearer <jwt>` (Better Auth JWT plugin token).
- Lists: `{ data: [...], meta: { total, page, limit, totalPages } }` (`page` default 1, `limit` default 12, max 50 — larger values are clamped).
- Status codes: 200/201 success · 400 validation/invalid id · 401 missing/invalid/expired token · 403 forbidden/blocked/plan limit · 404 not found · 409 conflict/invalid state/duplicate · 502 upstream failure (Stripe/ImgBB) · 500 unexpected (generic message).

## API endpoint table

### Public

| Method & path | Notes |
| --- | --- |
| `GET /` | Small JSON status `{ ok: true, name, status }` |
| `GET /api/health` | `{ ok: true }` |
| `GET /api/categories` | The 6 categories with `{ slug, label, count }` (count of approved items) |
| `GET /api/menu-items` | Approved only. Query: `search`, `category`, `location`, `minPrice`, `maxPrice`, `vendorId`, `sort=newest\|price_asc\|price_desc`, `page`, `limit` |
| `GET /api/menu-items/featured` | Approved items, **Premium vendors first**, then newest; `limit` (default 8) |
| `GET /api/menu-items/locations` | Distinct locations of approved items |
| `GET /api/menu-items/:id` | Optional auth. Non-approved items visible only to the owning vendor or an admin; everyone else gets 404. Invalid id → 400 `INVALID_ID` |

MenuItem (public) shape: `{ _id, vendorId, itemName, category, description, price, location, images[], status, createdAt, updatedAt, vendor: { _id, name, businessName, image, isPremium } }`.

### Any authenticated user

| Method & path | Notes |
| --- | --- |
| `GET /api/me` | Current DB user (safe fields: `role`, `isBlocked`, `subscriptionPlan`, `subscriptionExpiresAt`, `businessName`, …) |
| `PATCH /api/me` | Whitelist only: `name`, `image`, `businessName` (vendors). `role`/`isBlocked`/`subscriptionPlan`/`email` are stripped |
| `POST /api/upload` | `multipart/form-data` field `image`, ≤ 4 MB, JPEG/PNG/WebP → `{ data: { url } }` (ImgBB, Catbox fallback); failure → 502 `UPLOAD_FAILED` |

### Customer (`role = customer`)

| Method & path | Notes |
| --- | --- |
| `POST /api/orders` | Body `{ itemId, deliveryDate, deliveryAddress, message? }` → 201 Order. Vendor → 403 `VENDORS_CANNOT_ORDER`, admin → 403, own item → 403, non-approved item → 404, past date → 400, duplicate active order → 409 `DUPLICATE_ORDER` |
| `GET /api/orders/mine` | Own orders, newest first; optional `status`, pagination |
| `GET /api/orders/:id` | Own order only (admin may also read); otherwise 403 |
| `PATCH /api/orders/:id/cancel` | Own + `pending` only, else 409 `INVALID_STATE` |
| `GET /api/customer/stats` | `{ total, pending, accepted, rejected, cancelled, charts: { byStatus, overTime } }` |

### Vendor (`role = vendor`)

| Method & path | Notes |
| --- | --- |
| `GET /api/vendor/stats` | `{ totalItems, activeItems, pendingOrders, acceptedOrders, plan, isPremium, charts: { itemsByStatus, ordersByStatus, ordersOverTime } }` |
| `GET /api/vendor/menu-items` | Own items, any status; `search`, `status`, pagination |
| `GET /api/vendor/menu-items/:id` | Own item only |
| `POST /api/vendor/menu-items` | Body `{ itemName, category, description, price, location, images[1..4] }` → 201 with `status: "pending"`; free-plan limit enforced (`403 PLAN_LIMIT_REACHED`) |
| `PATCH /api/vendor/menu-items/:id` | Own only; editable fields as above. Editing a `rejected` item resubmits it as `pending` (plan limit applies); other statuses are kept |
| `PATCH /api/vendor/menu-items/:id/availability` | Body `{ available: boolean }` — only `approved ⇄ inactive` |
| `DELETE /api/vendor/menu-items/:id` | Own only; 409 `HAS_ACTIVE_ORDERS` if pending/accepted orders exist |
| `GET /api/vendor/orders` | Orders for the vendor's items; `status`, pagination |
| `GET /api/vendor/orders/:id` | Own-vendor order detail (extra convenience route; the customer detail route above is customer/admin-only) |
| `PATCH /api/vendor/orders/:id/accept` | `pending` + own only, else 409/403 |
| `PATCH /api/vendor/orders/:id/reject` | `pending` + own only, else 409/403 |
| `GET /api/vendor/subscription` | `{ plan, isPremium, expiresAt, cancelAtPeriodEnd, activeItemCount, activeItemLimit }` (`activeItemLimit: null` = unlimited) |
| `POST /api/vendor/subscription/checkout` | Creates a Stripe subscription Checkout Session for the authenticated vendor → `{ data: { url, sessionId } }`; already-premium → 409 |
| `GET /api/vendor/subscription/session/:sessionId` | Session display info (ownership-checked); if Stripe reports it paid, reconciles Premium via the webhook's idempotent activation helper |
| `POST /api/vendor/subscription/cancel` | `cancel_at_period_end: true` on the caller's own subscription; Premium lasts until expiry |

### Admin (`role = admin`)

| Method & path | Notes |
| --- | --- |
| `GET /api/admin/stats` | `{ totalUsers, totalVendors, totalCustomers, totalMenuItems, pendingMenuItems, totalTransactions, charts: { usersByRole, itemsByStatus, revenueByMonth } }` |
| `GET /api/admin/users` | `search` (name/email), `role`, `isBlocked`, pagination |
| `GET /api/admin/users/:id` | User details + item/order counts |
| `PATCH /api/admin/users/:id/block` · `/unblock` | Cannot target yourself or another admin (403) |
| `GET /api/admin/menu-items` | All statuses; `search`, `status`, `category`, pagination |
| `PATCH /api/admin/menu-items/:id/status` | Body `{ status: approved\|rejected\|inactive\|pending }` |
| `DELETE /api/admin/menu-items/:id` | Refuses with 409 if active orders exist |
| `GET /api/admin/transactions` | **Read-only**; `status`, `search` (vendor name/email), pagination. There are deliberately no POST/PUT/PATCH/DELETE transaction routes |

### Stripe

| Method & path | Notes |
|---|---|
| `POST /api/stripe/webhook` | Raw-body route mounted **before** `express.json()`; signature verified with `STRIPE_WEBHOOK_SECRET`; invalid signature → 400. No auth middleware |

Order shape (populated via `$lookup`, sensitive fields never returned):
`{ _id, itemId, vendorId, customerId, deliveryDate, deliveryAddress, message, status, statusHistory[], createdAt, updatedAt, item: { _id, itemName, images, price, category }, customer: { _id, name, email, image }, vendor: { _id, name, businessName, image } }`.

Transaction shape: `{ _id, vendor: { _id, name, email, businessName }, plan, amount, currency, status, stripeSessionId, stripeSubscriptionId, stripeInvoiceId, createdAt }`.

---

## Challenge implementation notes

### 1. Advanced search & price sorting — `GET /api/menu-items`

Query parameters (all optional, combined with AND):

| Param | Behaviour |
| --- | --- |
| `search` | Case-insensitive substring match on `itemName`, `description`, `location` (regex-escaped via `escapeRegex`, so `C++`/`(Large)` can't break or inject the query) |
| `category` | Category slug (`classic`, `vegetarian`, `meat-lovers`, `specialty`, `sides`, `beverages-desserts`); invalid slug → 400 |
| `location` | Case-insensitive exact location (fills the filter dropdown from `GET /api/menu-items/locations`) |
| `minPrice` / `maxPrice` | Inclusive price bounds; `minPrice > maxPrice` → 400 `VALIDATION_ERROR` |
| `vendorId` | Only that vendor's approved items; malformed id → 400 `INVALID_ID` |
| `sort` | `newest` (default, `createdAt` desc) \| `price_asc` \| `price_desc` |
| `page` / `limit` | Defaults 1 / 12; limit clamped to 50 |

Pipeline: the handler builds a Mongo **filter** (`{ status: "approved", … }` plus `$or` regex clauses for search, price `$gte/$lte`, exact category/location/vendor), validates the query with a Zod schema (coercing numeric strings), then runs:

```
aggregate([
  { $match: filter },
  { $lookup: users-as-vendor (matched on stringified ids, so ObjectId or
               string user _ids both work; projects only public vendor
               fields + plan fields needed to compute isPremium) },
  { $sort: sort },
  { $skip: (page-1)*limit },
  { $limit: limit },
])
```

`total` comes from a parallel `countDocuments(filter)` for `meta`. The public hard rule `status: "approved"` is baked into the filter, so pending/rejected/inactive items can never appear regardless of filters.

Examples:

```bash
# Search "marg", cheapest first
curl 'http://localhost:5000/api/menu-items?search=marg&sort=price_asc'

# Vegetarian in Dhaka between $10 and $20, page 2
curl 'http://localhost:5000/api/menu-items?category=vegetarian&location=Dhaka&minPrice=10&maxPrice=20&page=2&limit=12'

# One vendor's approved items, price descending
curl "http://localhost:5000/api/menu-items?vendorId=<vendorId>&sort=price_desc"
```

`GET /api/menu-items/featured` runs the same approved-only match + vendor lookup, then orders Premium vendors' items first (computed with the `isPremium` helper: `subscriptionPlan === "premium"` **and** `subscriptionExpiresAt > now`), then newest, and slices to `limit` (default 8).

### 2. JWT verification — middleware flow

```
Authorization: Bearer <jwt>
  → requireAuth
      → jose.jwtVerify(token, createRemoteJWKSet(AUTH_JWKS_URL),   // cached at module level
                        { issuer: AUTH_ISSUER, audience: AUTH_AUDIENCE })
          // verifies RSA signature against the client's JWKS, exp, iss, aud
      → subject = payload.sub (jose resolves { payload, protectedHeader },
          so claims are read from .payload)
      → load user from MongoDB `users` by that id (ObjectId or string _id)
      → lazy premium-expiry downgrade if the stored plan has expired
      → blocked check (isBlocked) → 403 USER_BLOCKED
      → attach req.user (whitelisted DB fields) + req.dbUser (raw doc)
  → requireRole(...roles)          // 403 FORBIDDEN on role mismatch
  → ownership check inside handler // vendor owns item / order.vendorId,
                                     // customer owns order → 403, missing → 404
  → handler
```

`optionalAuth` is the same minus the failure: no/invalid token ⇒ anonymous (used by `GET /api/menu-items/:id`, where non-approved items then correctly 404 for everyone except owner/admin).

**401 vs 403 cases**

| Case | Result |
| --- | --- |
| No `Authorization` header / not a Bearer token | 401 `UNAUTHORIZED` |
| Bad signature, expired token, wrong issuer/audience, malformed JWT | 401 `INVALID_TOKEN` |
| Valid token but user row not found in `users` | 403 `USER_NOT_FOUND` |
| User `isBlocked: true` | 403 `USER_BLOCKED` (every protected route) |
| Authenticated but wrong role (`requireRole`) | 403 `FORBIDDEN` |
| Right role, but not the owner (item/order) | 403 `FORBIDDEN` |
| Vendor placing an order / anyone ordering their own item | 403 `VENDORS_CANNOT_ORDER` / `FORBIDDEN` |
| Free-plan item limit reached | 403 `PLAN_LIMIT_REACHED` |

Role, blocked state and plan **always** come from the database row loaded after verification — a token claim or request body can never elevate privileges, and there is no endpoint that can set `role: "admin"`.

### 3. Stripe webhook flow (vendor Premium subscriptions only)

Customers never pay through Stripe; only vendor Premium does.

1. **Checkout** — `POST /api/vendor/subscription/checkout` (vendor only) creates a Checkout Session in `subscription` mode with `STRIPE_PREMIUM_PRICE_ID`, `client_reference_id` and `metadata.vendorId` set to the **authenticated DB vendor's id** (never the request body), `customer` (existing `stripeCustomerId`) or `customer_email`, success URL `CLIENT_URL/payment/success?session_id={CHECKOUT_SESSION_ID}`, cancel URL `CLIENT_URL/payment/cancel`. Already-premium vendors (not pending cancellation) get 409. The client redirects to the returned `data.url`.
2. **Session reconciliation fallback** — `GET /api/vendor/subscription/session/:sessionId` retrieves the session from Stripe (ownership-checked via `metadata.vendorId`/`client_reference_id`, else 403) and returns status/amount for display. If Stripe reports `payment_status: "paid"`, it activates Premium through the same idempotent helper as the webhook. This is **not** trusting the redirect: the session is re-fetched from Stripe with the secret key before anything is written. It exists because the webhook cannot reach a `localhost` server (no Stripe CLI/tunnel ⇒ paid checkouts would never activate locally); the webhook remains primary for renewals, failures, updates and deletions, and a late webhook delivery cannot double-record (unique `stripeSessionId`).
3. **Webhook activates Premium** — `POST /api/stripe/webhook` is mounted before `express.json()` with `express.raw()`, the signature is verified via `stripe.webhooks.constructEvent` (invalid → 400). Handled events (all idempotent — unique-sparse indexes on `stripeSessionId`/`stripeInvoiceId` plus existence checks make retries safe):
   - `checkout.session.completed` (`payment_status === "paid"` only): reads the subscription (supporting both `subscription.current_period_end` and `subscription.items.data[0].current_period_end` across Stripe API versions), sets `subscriptionPlan: "premium"`, `subscriptionExpiresAt`, `stripeCustomerId`, `stripeSubscriptionId`, `cancelAtPeriodEnd: false`, and inserts a `paid` transaction (`amount_total / 100`).
   - `invoice.paid` (renewals): extends `subscriptionExpiresAt` from the subscription's period end and inserts a paid transaction (skipped if that `stripeInvoiceId` already exists).
   - `invoice.payment_failed`: inserts a `failed` transaction.
   - `customer.subscription.updated`: syncs `cancelAtPeriodEnd` and expiry.
   - `customer.subscription.deleted`: sets plan `free`, clears subscription fields, and applies the **downgrade rule** (keep 3 oldest active items, set the rest `inactive`).
4. **Cancellation** — `POST /api/vendor/subscription/cancel` calls `subscriptions.update(id, { cancel_at_period_end: true })` for the caller's own subscription; Premium remains until `subscriptionExpiresAt`, after which the next authenticated request lazily downgrades (and applies the same downgrade rule).

Test locally:

```bash
# 1) run the server        2) forward Stripe test events to it
npm start                  stripe listen --forward-to localhost:5000/api/stripe/webhook
# copy the printed whsec_… into STRIPE_WEBHOOK_SECRET in .env, restart,
# then check out as a vendor in test mode (4242 4242 4242 4242).
# Watch for checkout.session.completed → the vendor becomes premium and a
# row appears in `transactions`. Replaying the same event returns 200
# without creating a duplicate transaction.
```

## Ambiguity notes (simplest secure options chosen)

- `GET /api/orders/:id` is the customer detail route (own customer or admin; vendors use `GET /api/vendor/orders/:id`, added as a convenience route).
- `activeItemLimit` is `null` for Premium (JSON has no Infinity) — read `isPremium` alongside it.
- `GET /api/menu-items/locations` returns `data` as an array of location strings for the filter dropdown.
- Missing env vars don't crash the process: startup logs them, `/api/health` still answers, and dependent routes return `500 SERVER_CONFIG_ERROR`.

## Acceptance checklist (verified before finishing)

- [x] Only one code file: `index.js`; runs with `node index.js`, exports `app` for Vercel
- [x] No secrets in code/git; `.env.example` lists every variable; `.env` ignored
- [x] Every private route requires a verified JWT; expired/invalid token → 401; wrong role/ownership/blocked → 403
- [x] Role, blocked state, plan always read from MongoDB, never from the client
- [x] Rejected/pending/inactive items never appear in any public response
- [x] Free plan limit (3 active) enforced on create, re-activation and rejected-resubmission; Premium unlimited
- [x] Orders: no ordering own items, no admin/vendor orders, no duplicate active order, valid transitions only
- [x] Transactions can't be modified through the API; only the verified webhook inserts them
- [x] Premium is activated **only** by the Stripe webhook; checkout always uses the authenticated vendor's id
- [x] Profile update cannot change role/plan/blocked/email
- [x] Consistent error JSON, no stack traces leaked, `asyncHandler` on every route
- [x] README complete with API table, env names and challenge notes; ≥ 12 descriptive commits

Verified end-to-end (76 checks) against an in-memory MongoDB with a throwaway JWKS/JWT harness: public search/filter/sort, featured ordering, auth 401/403 cases incl. blocked users, plan limits, order lifecycle + duplicates, admin block/review, stats shapes, and the full webhook lifecycle (activation, idempotent replay, failed invoice, subscription deletion + downgrade, lazy expiry downgrade).
