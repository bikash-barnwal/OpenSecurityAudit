from fastapi import Depends, FastAPI

from .auth import current_user, require_admin

app = FastAPI()


@app.get("/orders")
async def orders(user=Depends(current_user)):
    return await db.orders(user.id)


@app.get("/orders/{order_id}")
async def one_order(order_id: int, user=Depends(current_user)):
    return await db.fetch_one("SELECT * FROM orders WHERE id = :id AND owner_id = :owner", {"id": order_id, "owner": user.id})


@app.delete("/orders/{order_id}")
async def drop_order(order_id: int, user=Depends(current_user)):
    await db.execute("DELETE FROM orders WHERE id = :id AND owner_id = :owner", {"id": order_id, "owner": user.id})


@app.get("/admin/users")
async def admin_users(user=Depends(require_admin)):
    return await db.fetch_all("SELECT * FROM users")
