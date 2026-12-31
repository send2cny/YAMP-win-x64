// CONTROLLER + entry point (Node MVC sample).
//
// A compact Model-View-Controller app on the kit's MySQL. The controller (these routes) takes
// requests, calls the model (model.js) for data, and hands the result to the view (views.js).
// No SQL or HTML lives here - that separation is the point of MVC.
//
// Setup:  python stack.py deps node       (installs express, knex, mysql2)
// Run:    node app.js                      then open  http://localhost:8101/
const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const model = require("./model");
const views = require("./views");

const app = express();
// Port: env override, else config/settings.json (mvcNodePort), else 3001
function settingPort() {
  try {
    const s = JSON.parse(fs.readFileSync(
      path.resolve(__dirname, "..", "..", "..", "config", "settings.json"), "utf8"));
    return Number(s.mvcNodePort);
  } catch { return NaN; }
}
const PORT = Number(process.env.YAMP_MVC_PORT) || settingPort() || 3001;
app.use(express.urlencoded({ extended: false }));

app.get("/", async (req, res) => {
  res.send(views.usersPage(await model.allUsers()));
});

app.post("/create", async (req, res) => {
  await model.addUser(req.body.name, req.body.email);
  res.redirect("/");
});

app.post("/delete/:id", async (req, res) => {
  await model.deleteUser(Number(req.params.id));
  res.redirect("/");
});

model.init()
  .then(() => app.listen(PORT, "127.0.0.1",
    () => console.log(`MVC + ORM sample (Node) on http://localhost:${PORT}/`)))
  .catch((e) => { console.error("Cannot reach MySQL:", e.message); process.exit(1); });
