import websockets


async def handler(websocket):
    await websocket.send("hello")


server = websockets.serve(handler, "0.0.0.0", 8765)
