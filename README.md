# shop-crm

## التشغيل محليًا
    npm install
    npm run setup
    npm run db:migrate
    npm run typecheck && npm run dev
رابط الدخول يظهر في الـ terminal.

## النشر
1. `npx wrangler d1 create shop-crm` وضع الـ ID في wrangler.toml
2. `npx wrangler r2 bucket create shop-crm-files`
3. `npm run db:migrate:remote`
4. `npx wrangler secret put` لكل من: ADMIN_EMAIL, APP_URL, MAIL_FROM, MAIL_MODE (=sendgrid), SENDGRID_API_KEY, SHOP_WEBHOOK_SECRET
5. `npm run deploy`

لا تستخدم MAIL_MODE=log على الخادم: روابط الدخول ستُكتب في السجلات.

## Webhook المتجر
POST /hooks/shop — body: {"id","email","name","amount_cents"}
Headers: x-timestamp (ثوانٍ)، x-signature = HMAC-SHA256 hex لـ `timestamp.body`.

## غير منجز بعد
معالجة bounce/complaint (مطلوبة قبل أي حملة حقيقية)، الاختبارات، الأدوار، pipeline، المهام، المحادثات، الأتمتة، SMS.

الإرسال: 15 رسالة كل 5 دقائق (مناسب لخطة Workers المجانية).
