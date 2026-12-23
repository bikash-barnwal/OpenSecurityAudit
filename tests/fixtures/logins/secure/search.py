import bcrypt
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
people = MongoClient().shop.people


@app.route("/find", methods=["POST"])
def find():
    wanted = request.get_json()
    return {"found": people.count_documents({"name": str(wanted["name"])})}


@app.route("/by-name")
def by_name():
    return {"found": people.count_documents({"name": request.args["name"]})}


def store(password: bytes) -> bytes:
    return bcrypt.hashpw(password, bcrypt.gensalt(12))
