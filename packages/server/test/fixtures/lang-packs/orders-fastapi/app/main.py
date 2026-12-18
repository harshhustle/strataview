from fastapi import FastAPI, Depends, APIRouter
from pydantic import BaseModel, Field
import httpx

from app.auth import get_current_user, require_admin

app = FastAPI()
router = APIRouter(prefix="/orders", dependencies=[Depends(get_current_user)])


class OrderIn(BaseModel):
    sku: str = Field(max_length=32)
    qty: int


@router.get("/{order_id}")
def get_order(order_id: int):
    return {"id": order_id}


@router.post("")
async def create_order(body: OrderIn):
    async with httpx.AsyncClient() as client:
        await client.post("http://inventory:8080/api/reserve", json={"sku": body.sku})
    return body


@app.delete("/admin/orders/{order_id}", dependencies=[Depends(require_admin)])
def delete_order(order_id: int):
    return None


@app.get("/public/status")
def status():
    return {"ok": True}


app.include_router(router, prefix="/api")
