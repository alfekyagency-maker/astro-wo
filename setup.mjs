import { existsSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
if (!existsSync(".dev.vars")) writeFileSync(".dev.vars", `MAIL_MODE=log
MAIL_FROM=hello@example.com
APP_URL=http://localhost:8787
ADMIN_EMAIL=alfekyagency@gmail.com
SHOP_WEBHOOK_SECRET=${randomBytes(32).toString("hex")}
`);
