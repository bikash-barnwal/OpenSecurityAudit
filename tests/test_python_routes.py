"""FastAPI and Flask put the login check on the route, the router, the app or the line that joins them."""

from __future__ import annotations

from conftest import put

DEPS = """from typing import Annotated
from fastapi import Depends, HTTPException


def get_session():
    yield open_database()


def active_account(token: str = ""):
    if not token:
        raise HTTPException(status_code=401)


def current_user_optional(token: str = ""):
    return None


Account = Annotated[dict, Depends(active_account)]
Database = Annotated[dict, Depends(get_session)]
"""
API = "from fastapi import APIRouter, Depends, FastAPI\nfrom deps import Account, Database, active_account, current_user_optional, get_session\n"


def guards(scan, repo) -> dict[str, bool]:
    return {r.symbol: bool(r.auth) for r in scan(repo)[0].inventory.routes}


def test_a_database_session_is_not_a_login(repo, scan):
    put(repo, {"deps.py": DEPS, "api.py": API + """
app = FastAPI()

@app.post("/a")
def plain(db=Depends(get_session)): ...

@app.post("/b")
def short_form(db: Database): ...

@app.post("/c")
def maybe(user=Depends(current_user_optional)): ...

@app.post("/d")
def checked(user=Depends(active_account)): ...

@app.post("/e")
def checked_short(user: Account, *, db: Database): ...

@app.post("/f", dependencies=[Depends(active_account)])
def on_the_decorator(): ...
"""})
    assert guards(scan, repo) == {"plain": False, "short_form": False, "maybe": False, "checked": True, "checked_short": True, "on_the_decorator": True}


def test_checks_on_routers_and_where_they_are_joined(repo, scan):
    router = "\nrouter = APIRouter({0})\n\n@router.post('/{1}')\ndef {1}(): ...\n"
    put(repo, {
        "deps.py": DEPS, "one.py": API + router.format("\n    prefix='/one',\n    dependencies=[Depends(active_account)],\n", "one"), "two.py": API + router.format("", "two"), "three.py": API + router.format("", "three"),
        "four.py": API + router.format("", "four"),
        "main.py": API + "import one, two, three\nfrom four import router as fourth\napp = FastAPI()\ninner = APIRouter()\ninner.include_router(two.router)\napp.include_router(one.router)\n"
                         "app.include_router(inner, dependencies=[Depends(active_account)])\napp.include_router(three.router)\napp.include_router(fourth, dependencies=[Depends(active_account)])\napp.include_router(fourth, prefix='/open')\n",
    })
    assert guards(scan, repo) == {"one": True, "two": True, "three": False, "four": False}


def test_loading_the_user_is_not_a_check(repo, scan):
    page = "from flask import Blueprint, abort, g, session\nbp = Blueprint('{0}', __name__)\n\n@bp.before_request\ndef before():\n    g.user = session.get('user_id')\n{1}\n@bp.route('/{0}', methods=['POST'])\ndef {0}(): ...\n"
    put(repo, {"a.py": page.format("loads", ""), "b.py": page.format("refuses", "    if g.user is None:\n        abort(401)\n")})
    assert guards(scan, repo) == {"loads": False, "refuses": True}


def test_open_routes_are_named_when_most_are_open(repo, scan):
    put(repo, {"deps.py": DEPS, "api.py": API + "app = FastAPI()\n" + "".join(f"\n@app.post('/{n}')\ndef {n}(): ...\n" for n in ("orders", "books", "pages")) + "\n@app.post('/mine')\ndef mine(user: Account): ...\n"})
    found = [f for f in scan(repo)[0].findings if f.rule == "auth.missing"]
    assert len(found) == 1 and "1 of 4" in found[0].observed


VIEWS = """from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.views import View
from django.views.decorators.http import require_POST
from rest_framework.permissions import AllowAny
from rest_framework.viewsets import ModelViewSet

@login_required
def checked(request): ...

@require_POST
def open_delete(request, pk): ...

def wrapped(request):
    if request.method == "POST": ...

class Mine(LoginRequiredMixin, View):
    def post(self, request): ...

class Anyone(View):
    def post(self, request): ...

class Books(ModelViewSet): ...

class Signs(ModelViewSet):
    permission_classes = [AllowAny]
"""


def test_django_joins_addresses_and_views(repo, scan):
    put(repo, {
        "site/urls.py": "from django.urls import include, path\nurlpatterns = [path('shop/', include('shop.urls'))]\n",
        "site/settings.py": "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n",
        "shop/views.py": VIEWS,
        "shop/urls.py": "from django.contrib.auth.decorators import login_required\nfrom django.urls import path\nfrom . import views\nrouter.register('books', views.Books)\nrouter.register('signs', views.Signs)\n"
                        "urlpatterns = [path('checked', views.checked), path('delete/<int:pk>', views.open_delete), path('wrapped', login_required(views.wrapped)), path('mine', views.Mine.as_view()), path('anyone', views.Anyone.as_view())]\n",
    })
    routes = {r.symbol: r for r in scan(repo)[0].inventory.routes}
    assert {name: bool(r.auth) for name, r in routes.items()} == {"checked": True, "open_delete": False, "wrapped": True, "Mine": True, "Anyone": False, "Books": True, "Signs": False}
    assert (routes["open_delete"].path, routes["open_delete"].methods) == ("/shop/delete/<int:pk>", ["POST"])
