import { randomBytes, randomUUID, scrypt as scryptCallback } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { config as loadEnv } from "dotenv";
import pg from "pg";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
loadEnv({ path: path.resolve(__dirname, "../.env.local") });
loadEnv({ path: path.resolve(__dirname, "../.env") });

const { Client } = pg;
const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
  console.error("DATABASE_URL is required");
  process.exit(1);
}

const N = 16384;
const R = 8;
const P = 1;
const KEY_LENGTH = 64;

function scryptAsync(password, salt, keylen) {
  return new Promise((resolve, reject) => {
    scryptCallback(password, salt, keylen, { N, r: R, p: P }, (error, key) => {
      if (error) reject(error);
      else resolve(key);
    });
  });
}

async function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = await scryptAsync(password, salt, KEY_LENGTH);
  return `scrypt$${N}$${R}$${P}$${salt.toString("base64url")}$${hash.toString("base64url")}`;
}

const client = new Client({ connectionString: databaseUrl });
await client.connect();
try {
  const users = await client.query("SELECT email FROM users LIMIT 1");
  if (!users.rowCount) {
    const email = process.env.ADMIN_EMAIL;
    const password = process.env.ADMIN_PASSWORD;
    if (!email || !password) {
      throw new Error("ADMIN_EMAIL and ADMIN_PASSWORD are required to create the operator account");
    }
    await client.query(
      "INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)",
      [randomUUID(), email, await hashPassword(password)],
    );
    console.log(`operator created: ${email}`);
  } else {
    console.log(`operator exists: ${users.rows[0].email}`);
  }

  const main = await client.query("SELECT id, is_default FROM campaigns WHERE slug = 'main' LIMIT 1");
  if (!main.rowCount) {
    await client.query(
      "INSERT INTO campaigns (id, slug, name, description, is_default) VALUES ($1, 'main', 'main', 'Default campaign', true)",
      [randomUUID()],
    );
    console.log("campaign created: main");
  } else if (!main.rows[0].is_default) {
    await client.query("UPDATE campaigns SET is_default = true WHERE id = $1", [main.rows[0].id]);
    console.log("campaign marked default: main");
  } else {
    console.log("campaign exists: main");
  }
} finally {
  await client.end();
}
