from fastapi import Depends, FastAPI

from .auth import current_user

app = FastAPI()


@app.get("/orders")
async def orders(user=Depends(current_user)):
    return await db.orders(user.id)


@app.post("/orders")
async def new_order(order: Order, user=Depends(current_user)):
    return await db.add(user.id, order)


@app.get("/orders/{order_id}")
async def one_order(order_id: int, user=Depends(current_user)):  # expect: authz.object-owner
    return await db.fetch_one("SELECT * FROM orders WHERE id = :id", {"id": order_id})


@app.delete("/orders/{order_id}")
async def drop_order(order_id: int):  # expect: auth.missing
    await db.execute("DELETE FROM orders WHERE id = :id", {"id": order_id})


@app.get("/admin/users")
async def admin_users(user=Depends(current_user)):  # expect: authz.admin-open
    return await db.fetch_all("SELECT * FROM users")
