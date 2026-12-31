#!/usr/bin/env python3
"""CONTROLLER + entry point (Python MVC sample).

A compact Model-View-Controller app on the kit's MariaDB. The controller (these routes) takes requests,
calls the model (model.py) for data, and hands the result to the view (views.py). No SQL or HTML
lives here - that separation is the whole point of MVC.

Setup:  python stack.py deps python      (installs Flask, SQLAlchemy, PyMySQL)
Run:    python app.py                     then open  http://localhost:8100/
"""
import os

from flask import Flask, redirect, request

import model
import views

app = Flask(__name__)
# Port: env override, else config/settings.json (mvcPythonPort), else 8001
PORT = int(os.environ.get("YAMP_MVC_PORT")
           or model._json("config/settings.json").get("mvcPythonPort", 8001))


@app.get("/")
def index():
    model.seed_if_empty()
    return views.users_page(model.all_users())


@app.post("/create")
def create():
    model.add_user(request.form["name"], request.form["email"])
    return redirect("/")


@app.post("/delete/<int:user_id>")
def destroy(user_id):
    model.delete_user(user_id)
    return redirect("/")


if __name__ == "__main__":
    print("MVC + ORM sample (Python) on http://localhost:%d/" % PORT)
    app.run(host="127.0.0.1", port=PORT)
