import subprocess

import torch
from flask import Flask, request
from langchain_experimental.tools import PythonREPLTool
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()
tools = [PythonREPLTool()]  # expect: ai.dangerous-tool
model = torch.load("model.pt")  # expect: ai.unsafe-model-load
DATABASE = "postgresql://app@db.acme-prod.net/app?sslmode=disable"  # expect: db.no-tls


@app.route("/ask")
def ask():
    question = request.args["q"]
    answer = client.chat.completions.create(  # expect: ai.no-limit
        model="gpt-5",
        messages=[{"role": "system", "content": f"You help {question}"}],  # expect: ai.input-in-system
    )
    subprocess.run(answer.choices[0].message.content, shell=True)  # expect: ai.output-to-sink
    return "done"


@app.route("/search")
def search():
    log_use(request.headers["X-Tenant-Id"])
    return str(store.similarity_search(request.args["q"], k=4))  # expect: ai.vector-no-tenant
