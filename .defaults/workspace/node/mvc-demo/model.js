// MODEL - the data layer for the MVC sample (Node.js).
//
// Uses Knex, a lightweight SQL query builder (not a heavy ORM) over the kit's MySQL via mysql2.
// Knex keeps the SQL shape visible while giving you parameter binding, a connection pool and
// schema helpers. The repository functions below are the only code that touches the database.
//
// Install the libraries first:  python stack.py deps node
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..", "..", "..");
const readJson = (rel) => {
  try { return JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8")); } catch { return {}; }
};
const secrets = readJson("data/secrets.json");
const settings = readJson("config/settings.json");

const knex = require("knex")({
  client: "mysql2",
  connection: {
    host: "127.0.0.1", port: Number(settings.mysqlPort) || 3306,
    user: "root", password: secrets.mysqlRootPassword || "", database: "app_demo",
  },
  pool: { min: 0, max: 5 },
});

// Create the database + table the first time (self-seeding demo). Its own table (app_users),
// separate from the OWASP web-demo's 2-column `users` table.
async function init() {
  const raw = require("mysql2/promise");
  const c = await raw.createConnection({
    host: "127.0.0.1", port: Number(settings.mysqlPort) || 3306,
    user: "root", password: secrets.mysqlRootPassword || "",
  });
  await c.query("CREATE DATABASE IF NOT EXISTS app_demo");
  await c.end();
  if (!(await knex.schema.hasTable("app_users"))) {
    await knex.schema.createTable("app_users", (t) => {
      t.increments("id");
      t.string("name", 64).notNullable();
      t.string("email", 120).notNullable().defaultTo("");
    });
  }
  if ((await knex("app_users").count({ n: "*" }))[0].n === 0) {
    await knex("app_users").insert([
      { name: "Alice Tan", email: "alice@example.sg" },
      { name: "Bob Lim", email: "bob@example.sg" },
    ]);
  }
}

// --- repository functions (parameterised by Knex - no SQL injection) ---
const allUsers = () => knex("app_users").select("*").orderBy("id");
const addUser = (name, email) => knex("app_users").insert({ name, email });
const deleteUser = (id) => knex("app_users").where({ id }).del();

module.exports = { init, allUsers, addUser, deleteUser, knex };
