import asyncio
import json

import websockets


async def handler(websocket):
    async for raw in websocket:
        order = json.loads(raw)
        await websocket.send(json.dumps({"symbol": order["symbol"]}))


async def main():
    async with websockets.serve(handler, "0.0.0.0", 8765):
        await asyncio.Future()


asyncio.run(main())
