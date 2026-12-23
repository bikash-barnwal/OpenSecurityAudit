"""What the project is made of. Everything here is read from files; guesses are kept apart as assumptions."""

from __future__ import annotations

import re
from collections import Counter

from ..core.models import Component, Inventory
from .walk import CODE, LANGUAGES, Repo

FRAMEWORKS = {
    "react": "React", "next": "Next.js", "vue": "Vue", "nuxt": "Nuxt", "svelte": "Svelte", "@angular/core": "Angular", "express": "Express", "fastify": "Fastify", "koa": "Koa", "@nestjs/core": "NestJS", "hono": "Hono", "electron": "Electron", "react-native": "React Native",
    "fastapi": "FastAPI", "flask": "Flask", "django": "Django", "djangorestframework": "Django REST framework", "tornado": "Tornado", "aiohttp": "aiohttp", "starlette": "Starlette", "celery": "Celery", "rails": "Ruby on Rails", "sinatra": "Sinatra",
    "laravel/framework": "Laravel", "symfony/symfony": "Symfony", "gin-gonic/gin": "Gin", "labstack/echo": "Echo", "spring-boot": "Spring Boot", "socket.io": "Socket.IO", "graphql": "GraphQL", "@trpc/server": "tRPC", "actix-web": "Actix", "axum": "Axum",
}
STORES = {"pg": "PostgreSQL", "psycopg2": "PostgreSQL", "psycopg2-binary": "PostgreSQL", "psycopg": "PostgreSQL", "asyncpg": "PostgreSQL", "mysql": "MySQL", "mysql2": "MySQL", "pymysql": "MySQL", "mysqlclient": "MySQL", "mongoose": "MongoDB", "mongodb": "MongoDB", "pymongo": "MongoDB", "motor": "MongoDB", "redis": "Redis", "ioredis": "Redis",
          "sqlite3": "SQLite", "better-sqlite3": "SQLite", "@supabase/supabase-js": "Supabase", "supabase": "Supabase", "firebase": "Firebase", "firebase-admin": "Firebase", "@prisma/client": "Prisma (database from its schema)", "sqlalchemy": "SQL database through SQLAlchemy", "elasticsearch": "Elasticsearch", "cassandra-driver": "Cassandra", "neo4j": "Neo4j",
          "chromadb": "Chroma (vectors)", "pinecone": "Pinecone (vectors)", "@pinecone-database/pinecone": "Pinecone (vectors)", "qdrant-client": "Qdrant (vectors)", "weaviate-client": "Weaviate (vectors)", "pgvector": "pgvector", "kafkajs": "Kafka", "kafka-python": "Kafka", "pika": "RabbitMQ", "amqplib": "RabbitMQ"}
AI = {"openai": "OpenAI", "anthropic": "Anthropic", "@anthropic-ai/sdk": "Anthropic", "langchain": "LangChain", "langchain-core": "LangChain", "langgraph": "LangGraph", "llama-index": "LlamaIndex", "ai": "Vercel AI SDK", "@ai-sdk/openai": "Vercel AI SDK", "transformers": "Hugging Face Transformers", "torch": "PyTorch", "tensorflow": "TensorFlow", "crewai": "CrewAI",
      "@modelcontextprotocol/sdk": "Model Context Protocol", "mcp": "Model Context Protocol", "fastmcp": "Model Context Protocol", "google-generativeai": "Google Gemini", "@google/generative-ai": "Google Gemini", "litellm": "LiteLLM", "ollama": "Ollama", "groq": "Groq", "cohere": "Cohere", "mistralai": "Mistral", "claude-agent-sdk": "Claude Agent SDK", "openai-agents": "OpenAI Agents SDK"}
SERVICES = {"stripe": "Stripe", "twilio": "Twilio", "@sendgrid/mail": "SendGrid", "sendgrid": "SendGrid", "boto3": "AWS", "aws-sdk": "AWS", "@aws-sdk/client-s3": "AWS S3", "google-cloud-storage": "Google Cloud", "@google-cloud/storage": "Google Cloud", "azure-storage-blob": "Azure", "razorpay": "Razorpay", "@slack/web-api": "Slack", "slack-sdk": "Slack", "resend": "Resend",
            "@clerk/nextjs": "Clerk (login)", "next-auth": "Auth.js (login)", "@auth0/nextjs-auth0": "Auth0 (login)", "auth0": "Auth0 (login)", "@sentry/node": "Sentry", "sentry-sdk": "Sentry", "algoliasearch": "Algolia", "nodemailer": "SMTP mail", "pusher": "Pusher"}
MANAGERS = {"package-lock.json": "npm", "yarn.lock": "Yarn", "pnpm-lock.yaml": "pnpm", "bun.lock": "Bun", "bun.lockb": "Bun", "poetry.lock": "Poetry", "uv.lock": "uv", "Pipfile": "Pipenv", "requirements.txt": "pip", "go.mod": "Go modules", "Cargo.toml": "Cargo", "Gemfile": "Bundler", "composer.json": "Composer", "pom.xml": "Maven", "build.gradle": "Gradle", "build.gradle.kts": "Gradle"}
ARTEFACTS = {
    "Containers": r"(^|/)(Dockerfile[\w.-]*|Containerfile|[\w.-]+\.dockerfile|(docker-)?compose[\w.-]*\.ya?ml)$", "CI pipelines": r"^\.github/workflows/|(^|/)(\.gitlab-ci\.yml|Jenkinsfile|azure-pipelines\.yml|bitbucket-pipelines\.yml)$|^\.circleci/", "Terraform": r"\.(tf|tfvars)$",
    "Web server settings": r"(^|/)(nginx[\w.-]*\.conf|default\.conf|Caddyfile|haproxy\.cfg)$|(^|/)nginx/.*\.conf$", "API schemas": r"(^|/)(openapi|swagger)[\w.-]*\.(ya?ml|json)$|\.(graphql|proto)$", "Database changes": r"(^|/)(migrations?|alembic)/.*\.(sql|py|js|ts)$|\.prisma$",
    "Agent and editor settings": r"^(\.claude|\.cursor|\.vscode|\.devcontainer|\.idea)/|(^|/)(\.mcp\.json|CLAUDE\.md|AGENTS\.md|\.cursorrules)$", "Compiled files": r"\.(exe|dll|so|dylib|jar|class|wasm|node|pyc)$", "Archives": r"\.(zip|tar|tgz|gz|7z|rar)$", "Mobile": r"(^|/)(AndroidManifest\.xml|Info\.plist)$",
}


def inventory(repo: Repo, parts: list[Component], packages: set[str]) -> Inventory:
    own = [f for f in repo.files.values() if not f.copied]
    langs = Counter(LANGUAGES[f.suffix] for f in own if f.suffix in LANGUAGES)
    names = packages | {p.name for p in parts if p.direct is not False}
    text_go = " ".join(p.name for p in parts if p.ecosystem in ("Go", "Maven"))
    out = Inventory(
        files_total=len(repo.files), bytes_total=repo.bytes_total, languages=dict(langs.most_common()),
        frameworks=_pick(FRAMEWORKS, names, text_go), data_stores=_pick(STORES, names, ""), ai=_pick(AI, names, ""), external_services=_pick(SERVICES, names, ""),
        package_managers=sorted({MANAGERS[f.name] for f in own if f.name in MANAGERS}), skipped=repo.skipped[:200],
        symlinks=[f"{path} -> {goal}{' (leaves the repository, not followed)' if out else ' (not followed)'}" for path, goal, out in repo.symlinks[:100]],
    )
    for label, pattern in ARTEFACTS.items():
        rx = re.compile(pattern)
        if found := [f.path for f in own if rx.search(f.path)][:60]:
            out.artefacts[label] = found
    copied = sum(f.copied for f in repo.files.values())
    if copied:
        out.facts.append(f"{copied} files look copied, built or minified. They were checked for malware signs, not for this project's own flaws.")
    tests = [f.path for f in own if f.test and f.suffix in CODE]
    if tests:
        places = Counter(p.rpartition("/")[0].split("/")[0] or "(top folder)" for p in tests)
        out.facts.append(f"{len(tests)} code files look like tests or samples, mostly in {', '.join(k for k, _ in places.most_common(5))}. They were checked for secrets and malware signs only.")
    if repo.excluded:
        out.facts.append("Folders that were not read: " + ", ".join(f"{k} ({v})" for k, v in repo.excluded.most_common(12)) + ".")
    if repo.git_dir == "file":
        out.facts.append(".git is a file that points elsewhere. It was not followed.")
    if repo.truncated:
        out.facts.append("The repository is larger than the size limit, so part of it was not read.")
    return out


def declared(repo: Repo) -> set[str]:
    """Package names in the manifests, also when there is no lockfile."""
    out: set[str] = set()
    for file in repo.files.values():
        if file.text is None or file.copied:
            continue
        if file.name == "package.json":
            out |= set(re.findall(r'^[ \t]*"((?:@[\w.-]+/)?[\w.-]+)"\s*:\s*"(?:[\^~>=<]|\d|\*|latest|workspace|npm:)', file.text, re.M))
        elif file.name in ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg") or re.match(r"requirements.*\.(txt|in)$", file.name):
            out |= {m.lower().replace("_", "-") for m in re.findall(r"""^[ \t]*["']?([A-Za-z][\w.-]+)["']?\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;]|$|["'],?$)""", file.text, re.M)}
    for file in repo.own(".py"):
        out |= {m.lower() for m in re.findall(r"^[ \t]*(?:from|import)\s+(\w+)", file.text, re.M)}
    return out


def _pick(table: dict[str, str], names: set[str], text: str) -> list[str]:
    return sorted({label for key, label in table.items() if key in names or "/" in key and not key.startswith("@") and key in text or key == "spring-boot" and key in text})
