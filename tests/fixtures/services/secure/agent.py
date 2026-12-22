import json

import torch
from flask import Flask, g, request
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()
model = torch.load("model.pt", weights_only=True)
DATABASE = "postgresql://app@db.acme-prod.net/app?sslmode=verify-full"
ACTIONS = {"list": list_items, "count": count_items}


@app.route("/ask")
def ask():
    answer = client.chat.completions.create(
        model="gpt-5",
        max_completion_tokens=300,
        messages=[{"role": "system", "content": "You pick one action."}, {"role": "user", "content": request.args["q"]}],
    )
    action = ACTIONS.get(json.loads(answer.choices[0].message.content).get("action"))
    return action() if action else "unknown"


@app.route("/search")
def search():
    return str(store.similarity_search(request.args["q"], k=4, filter={"tenant": g.tenant}))
