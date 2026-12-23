import bcrypt
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
people = MongoClient().shop.people


@app.route("/find", methods=["POST"])
def find():
    wanted = request.get_json()
    return {"found": people.count_documents({"name": wanted["name"]})}  # expect: inj.nosql


def store(password: bytes) -> bytes:
    return bcrypt.hashpw(password, bcrypt.gensalt(4))  # expect: auth.weak-cost
