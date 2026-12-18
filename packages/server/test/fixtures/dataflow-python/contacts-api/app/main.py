import os
from fastapi import FastAPI, Header
from pydantic import BaseModel
import httpx

app = FastAPI()


class ContactIn(BaseModel):
    email: str
    phone: str


def encrypt(contact: ContactIn):
    return httpx.post("http://vault-gateway:8080/v1/encrypt", json=contact.dict())


@app.post("/contacts")
def save_contact(body: ContactIn, x_protect: str | None = Header(None, alias="X-Protect")):
    if x_protect:
        encrypt(body)
    if os.environ.get("AUDIT_ENABLED") == "1":
        httpx.post("http://audit-service/v1/events", json={"email": body.email})
    return {"ok": True}
