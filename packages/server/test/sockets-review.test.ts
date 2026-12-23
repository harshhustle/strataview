/**
 * Code that looks like a login check on a socket and is not, next to the same code done right, and socket routes written
 * in ways that are easy to miss. Each case was once shown as protected, at the wrong path, or not at all.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, modelOf, type Tree } from './scan-tree.ts';

const { scan } = await import('../../cli/src/scan.ts');
const run = (tree: Tree) => withTree(tree, async (root) => {
  const { bundle } = await scan(root, 'repo');
  const m = modelOf(bundle), of = (svc: string, protocol = 'WebSocket') => [...m.endpoints.values()].filter((e) => e.service === svc && e.data.protocol === protocol);
  return {
    auth: (svc: string, protocol?: string) => Object.fromEntries(of(svc, protocol).map((e) => [e.data.path, e.data.authn.mechanism]).sort()),
    ep: (key: string) => m.endpoints.get(key)?.data as any,
    coverage: (svc: string) => { const c = bundle.services.find((s: any) => s.name === svc)!.coverage; return [c.expected_endpoints, c.extracted_endpoints]; },
  };
});

const FAST = `import contextlib, hmac, os, jwt
from fastapi import FastAPI, WebSocket
from limits import limiter
from core import logger, metrics, load_room
app = FastAPI()
KEY = os.environ["KEY"]
API_KEY = os.environ["API_KEY"]
TOKEN_LENGTH = 40
SCHEME = "Bearer"

def check(token):
    try:
        return jwt.decode(token, KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
`;
const ws = (path: string, body: string) => `
@app.websocket("${path}")
async def h_${path.replace(/\W/g, '_')}(websocket: WebSocket, token: str = "", room: str = ""):
${body.trim().split('\n').map((l) => `    ${l}`).join('\n')}
`;

test('Python: a check whose result is dropped, overwritten, swallowed or only reported protects nothing', async () => {
  const r = await run({
    'fast/requirements.txt': 'fastapi\npyjwt\n',
    'fast/main.py': FAST
      + ws('/reassigned', 'result = check(token)\nlogger.info(result)\nresult = await load_room(room)\nif not result:\n    await websocket.close()\n    return\nawait websocket.accept()')
      + ws('/kept', 'result = None\nif token:\n    result = check(token)\nif not result:\n    await websocket.close()\n    return\nawait websocket.accept()')
      + ws('/either', 'if room:\n    who = await load_room(room)\nelse:\n    who = check(token)\nif not who:\n    await websocket.close()\n    return\nawait websocket.accept()')
      + ws('/guest', 'who = check(token)\nif not who:\n    who = make_guest(room)\nif not who:\n    await websocket.close()\n    return\nawait websocket.accept()')
      + ws('/told', 'await websocket.accept()\ntry:\n    jwt.decode(token, KEY, algorithms=["HS256"])\nexcept jwt.PyJWTError:\n    await websocket.send_json({"error": "unauthorized"})\nwhile True:\n    await websocket.send_json(await websocket.receive_json())')
      + ws('/told-and-left', 'await websocket.accept()\ntry:\n    jwt.decode(token, KEY, algorithms=["HS256"])\nexcept jwt.PyJWTError:\n    await websocket.send_json({"error": "unauthorized"})\n    return\nwhile True:\n    await websocket.send_json(await websocket.receive_json())')
      + ws('/comment', 'if not hmac.compare_digest(websocket.headers.get("x-api-key", ""), API_KEY):\n    logger.warning("bad key, will raise")  # TODO: raise once every client sends a key\nmetrics.count("ws")\nawait websocket.accept()')
      + ws('/sometimes', 'if not hmac.compare_digest(websocket.headers.get("x-api-key", ""), API_KEY):\n    if STRICT:\n        await websocket.close()\n        return\nawait websocket.accept()')
      + ws('/limited', 'api_key = websocket.headers.get("x-api-key")\nif not await limiter.allow(api_key):\n    await websocket.close(code=1013)\n    return\nawait websocket.accept()')
      + ws('/opaque', 'api_key = websocket.headers.get("x-api-key")\nif not await gate.pass_through(api_key):\n    await websocket.close(code=1013)\n    return\nawait websocket.accept()')
      + ws('/length', 'if len(token) != TOKEN_LENGTH:\n    await websocket.close(code=1008)\n    return\nawait websocket.accept()')
      + ws('/scheme', 'auth = websocket.headers.get("authorization", "")\nif auth.split(" ")[0] != SCHEME:\n    await websocket.close(code=1008)\n    return\nawait websocket.accept()')
      + ws('/shared', 'if websocket.headers.get("x-api-key") != API_KEY:\n    await websocket.close(code=1008)\n    return\nawait websocket.accept()')
      + ws('/echoed', 'sent = websocket.cookies.get("token")\nif token != sent:\n    await websocket.close(code=1008)\n    return\nawait websocket.accept()')
      + ws('/matched', 'match room:\n    case "vip":\n        jwt.decode(token, KEY, algorithms=["HS256"])\nawait websocket.accept()')
      + ws('/looped', 'who = check(token)\nfor r in rooms:\n    who = r\nif not who:\n    await websocket.close()\n    return\nawait websocket.accept()')
      + ws('/twice', 'who = check(token)\nif not who:\n    who = await get_user_by_token(token)\nif not who:\n    await websocket.close()\n    return\nawait websocket.accept()')
      + ws('/suppress', 'with contextlib.suppress(jwt.PyJWTError):\n    claims = jwt.decode(token, KEY, algorithms=["HS256"])\nawait websocket.accept()')
      + ws('/suppress-tested', 'claims = None\nwith contextlib.suppress(jwt.PyJWTError):\n    claims = jwt.decode(token, KEY, algorithms=["HS256"])\nif claims is None:\n    await websocket.close()\n    return\nawait websocket.accept()'),
    'sock/requirements.txt': 'flask\nflask-sock\n',
    'sock/app.py': 'from flask import Flask, session\nfrom flask_sock import Sock\napp = Flask(__name__)\nsock = Sock(app)\n\n@sock.route("/told")\ndef told(ws):\n    if not session.get("user_id"):\n        ws.send("unauthorized")\n    while True:\n        ws.send(ws.receive())\n',
    'aio/requirements.txt': 'aiohttp\n',
    'aio/app.py': 'import os\nfrom aiohttp import web\nAPI_KEY = os.environ["API_KEY"]\n\nasync def told(request):\n    ws = web.WebSocketResponse()\n    await ws.prepare(request)\n    if request.headers.get("X-Api-Key") != API_KEY:\n        await ws.send_json({"error": "unauthorized"})\n    async for msg in ws:\n        await ws.send_str(msg.data)\n    return ws\n\napp = web.Application()\napp.router.add_get("/told", told)\n',
  });
  assert.deepEqual(r.auth('fast'), {
    '/comment': 'None', '/echoed': 'None', '/either': 'Unknown', '/guest': 'Unknown', '/kept': 'JWT_Custom', '/length': 'None', '/limited': 'None', '/looped': 'Unknown', '/matched': 'Unknown', '/opaque': 'Unknown', '/reassigned': 'None', '/scheme': 'None',
    '/shared': 'Bearer_Header_Custom', '/sometimes': 'Unknown', '/suppress': 'None', '/suppress-tested': 'JWT_Custom', '/told': 'None', '/told-and-left': 'JWT_Custom', '/twice': 'Bearer_Header_Custom',
  });
  assert.deepEqual(r.auth('sock'), { '/told': 'None' });
  assert.deepEqual(r.auth('aio'), { '/told': 'None' });
});

const goFn = (name: string, body: string) => `\nfunc ${name}(w http.ResponseWriter, r *http.Request) {\n${body}\n}\n`;
test('Go: err of another call, a dropped parse error, prefixes, rate limits and messages protect nothing', async () => {
  const up = 'conn, _ := upgrader.Upgrade(w, r, nil)\nconn.WriteMessage(1, nil)';
  const cases: [string, string][] = [
    ['reused', 'token, err := jwt.Parse(r.URL.Query().Get("token"), kf)\nif err != nil {\nlog.Println("bad token", err)\n}\n_ = token\nconn, err := upgrader.Upgrade(w, r, nil)\nif err != nil {\nreturn\n}\nconn.WriteMessage(1, nil)'],
    ['checked', `_, err := jwt.Parse(r.URL.Query().Get("token"), kf)\nif err != nil {\nhttp.Error(w, "no", 401)\nreturn\n}\n${up}`],
    ['told', 'conn, _ := upgrader.Upgrade(w, r, nil)\nif _, perr := jwt.Parse(r.URL.Query().Get("token"), kf); perr != nil {\nconn.WriteJSON("unauthorized")\n}\nfor {\nconn.ReadMessage()\n}'],
    ['claims', `token, _ := jwt.Parse(r.URL.Query().Get("token"), kf)\n_, ok := token.Claims.(jwt.MapClaims)\nif !ok {\nhttp.Error(w, "unauthorized", http.StatusUnauthorized)\nreturn\n}\n${up}`],
    ['valid', `token, _ := jwt.Parse(r.URL.Query().Get("token"), kf)\nif !token.Valid {\nhttp.Error(w, "unauthorized", http.StatusUnauthorized)\nreturn\n}\n${up}`],
    ['helped', `if tok := parsed(r.URL.Query().Get("token")); tok == nil {\nhttp.Error(w, "unauthorized", http.StatusUnauthorized)\nreturn\n}\n${up}`],
    ['limited', `token := r.Header.Get("X-Api-Key")\nif !limiter.Allow(token) {\nhttp.Error(w, "slow down", 429)\nreturn\n}\n${up}`],
    ['prefix', `auth := r.Header.Get("Authorization")\nif auth[:7] != bearerPrefix {\nhttp.Error(w, "unauthorized", 401)\nreturn\n}\n${up}`],
    ['either', `token, _ := jwt.Parse(r.URL.Query().Get("token"), kf)\nif claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {\n_ = claims\n${up}\n} else {\nhttp.Error(w, "unauthorized", 401)\n}`],
    ['cased', `switch r.URL.Query().Get("mode") {\ncase "strict":\nif _, err := jwt.Parse(r.URL.Query().Get("token"), kf); err != nil {\nhttp.Error(w, "unauthorized", 401)\nreturn\n}\n}\n${up}`],
    ['delegated', 'if _, err := jwt.Parse(r.URL.Query().Get("token"), kf); err != nil {\nhttp.Error(w, "unauthorized", 401)\n}\nserve(w, r)'],
  ];
  const r = await run({
    'sockd/go.mod': 'module x/sockd\n\nrequire (\n\tgithub.com/gorilla/websocket v1.5.0\n\tgithub.com/golang-jwt/jwt/v5 v5.0.0\n)\n',
    'sockd/main.go': `package main\n\nimport (\n\t"log"\n\t"net/http"\n\t"github.com/golang-jwt/jwt/v5"\n\t"github.com/gorilla/websocket"\n)\n\nconst bearerPrefix = "Bearer "\nconst constPath = "/constpath"\n\nvar upgrader = websocket.Upgrader{}\n\nfunc kf(t *jwt.Token) (interface{}, error) { return key, nil }\n\nfunc parsed(raw string) *jwt.Token {\n\ttok, _ := jwt.Parse(raw, kf)\n\treturn tok\n}\n${goFn('serve', up)}${cases.map(([n, b]) => goFn(n, b)).join('')}
type WSHandler struct{}

func (h *WSHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	conn.WriteMessage(1, nil)
}

type Plain struct{}

func (p *Plain) ServeHTTP(w http.ResponseWriter, r *http.Request) { w.Write(nil) }

func NewWS() *WSHandler { return &WSHandler{} }

func auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := jwt.Parse(r.Header.Get("Authorization"), kf); err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	${cases.map(([n]) => `http.HandleFunc("/${n}", ${n})`).join('\n\t')}
	http.Handle("/struct", &WSHandler{})
	http.Handle("/struct/made", NewWS())
	http.Handle("/struct/guarded", auth(&WSHandler{}))
	http.Handle("/plain", &Plain{})
	http.HandleFunc(constPath, serve)
	http.HandleFunc(pathFromEnv(), serve)
	http.ListenAndServe(":8080", nil)
}
`,
  });
  assert.deepEqual(r.auth('sockd'), {
    '/cased': 'Unknown', '/checked': 'JWT_Custom', '/claims': 'None', '/constpath': 'None', '/delegated': 'None', '/either': 'JWT_Custom', '/helped': 'None', '/limited': 'None', '/prefix': 'None', '/reused': 'None',
    '/struct': 'None', '/struct/guarded': 'JWT_Custom', '/struct/made': 'None', '/told': 'None', '/valid': 'JWT_Custom',
  });
  assert.equal(r.ep('sockd|ANY|/plain').protocol, 'REST');
  assert.deepEqual(r.coverage('sockd'), [17, 16], 'a path only known at run time is counted as unread');
});

test('Go: middleware around one server does not cover what another server serves', async () => {
  const main = (serve: string) => `package main\n\nimport (\n\t"net/http"\n\t"github.com/golang-jwt/jwt/v5"\n\t"github.com/gorilla/websocket"\n)\n\nvar upgrader = websocket.Upgrader{}\n\nfunc feed(w http.ResponseWriter, r *http.Request) {\n\tconn, _ := upgrader.Upgrade(w, r, nil)\n\tconn.WriteMessage(1, nil)\n}\n\nfunc stats(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\n\nfunc auth(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\tif _, err := jwt.Parse(r.Header.Get("Authorization"), kf); err != nil {\n\t\t\thttp.Error(w, "unauthorized", 401)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\n\nfunc main() {\n${serve}\n}\n`;
  const mod = 'module x\n\nrequire github.com/gorilla/websocket v1.5.0\n';
  const r = await run({
    'two/go.mod': mod, 'two/main.go': main('\thttp.HandleFunc("/feed", feed)\n\tadmin := http.NewServeMux()\n\tadmin.HandleFunc("/stats", stats)\n\tgo http.ListenAndServe(":9000", auth(admin))\n\tsrv := &http.Server{Addr: ":8080"}\n\tsrv.ListenAndServe()'),
    'other/go.mod': mod, 'other/main.go': main('\thttp.HandleFunc("/feed", feed)\n\tadmin := http.NewServeMux()\n\tadmin.HandleFunc("/stats", stats)\n\tgo http.ListenAndServe(":9000", auth(admin))\n\tstartDefault()'),
    'one/go.mod': mod, 'one/main.go': main('\tmux := http.NewServeMux()\n\tmux.HandleFunc("/feed", feed)\n\tsrv := &http.Server{Addr: ":8080", Handler: auth(mux)}\n\tsrv.ListenAndServe()'),
  });
  assert.deepEqual([r.auth('two'), r.auth('other'), r.auth('one')], [{ '/feed': 'None' }, { '/feed': 'None' }, { '/feed': 'JWT_Custom' }]);
});

test('Go gRPC: an auth interceptor is as good as the function it is given', async () => {
  const main = (fn: string, more = '') => `package main\n\nimport (\n\t"context"\n\t"github.com/golang-jwt/jwt/v5"\n\tgrpc_auth "github.com/grpc-ecosystem/go-grpc-middleware/auth"\n\t"google.golang.org/grpc"\n)\n\ntype server struct{}\n\nfunc (s *server) Get(ctx context.Context, r *pb.Req) (*pb.Rep, error) { return nil, nil }\n${more}\nfunc noop(ctx context.Context) (context.Context, error) { return ctx, nil }\n\nfunc verify(ctx context.Context) (context.Context, error) {\n\traw, err := grpc_auth.AuthFromMD(ctx, "bearer")\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tif _, err := jwt.Parse(raw, kf); err != nil {\n\t\treturn nil, err\n\t}\n\treturn ctx, nil\n}\n\nfunc lenient(ctx context.Context) (context.Context, error) {\n\traw, _ := grpc_auth.AuthFromMD(ctx, "bearer")\n\tif _, err := jwt.Parse(raw, kf); err != nil {\n\t\treturn ctx, nil\n\t}\n\treturn context.WithValue(ctx, "in", true), nil\n}\n\nfunc main() {\n\ts := grpc.NewServer(grpc.UnaryInterceptor(grpc_auth.UnaryServerInterceptor(${fn})))\n\tpb.RegisterQuotesServer(s, &server{})\n}\n`;
  const mod = 'module x\n\nrequire google.golang.org/grpc v1.0.0\n';
  const over = '\nfunc (s *server) AuthFuncOverride(ctx context.Context, m string) (context.Context, error) { return ctx, nil }\n';
  const r = await run({ 'open/go.mod': mod, 'open/main.go': main('noop'), 'shut/go.mod': mod, 'shut/main.go': main('verify'), 'soft/go.mod': mod, 'soft/main.go': main('lenient'), 'over/go.mod': mod, 'over/main.go': main('verify', over) });
  assert.deepEqual(['open', 'shut', 'soft', 'over'].map((s) => r.auth(s, 'gRPC')['/Quotes/Get']), ['None', 'JWT_Custom', 'None', 'None']);
});

const csproj = '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>';
test('C#: comments, messages, scheme names and [AllowAnonymous] protect nothing', async () => {
  const accept = 'using var ws = await context.WebSockets.AcceptWebSocketAsync();\nawait Pump(ws);';
  const map = (p: string, b: string) => `app.Map("${p}", async (HttpContext context) => {\n${b}\n});\n`;
  const r = await run({
    'raw/raw.csproj': csproj,
    'raw/Program.cs': `var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddAuthentication().AddJwtBearer();\nvar app = builder.Build();\napp.UseWebSockets();\n`
      + map('/comment', `if (!context.User.Identity.IsAuthenticated) { // TODO: throw here once the mobile app sends tokens\nlogger.LogWarning("anonymous socket"); }\n${accept}`)
      + map('/told', 'using var ws = await context.WebSockets.AcceptWebSocketAsync();\nif (!context.User.Identity.IsAuthenticated) { await ws.SendAsync(Encoding.UTF8.GetBytes("unauthorized"), WebSocketMessageType.Text, true, default); }\nawait Pump(ws);')
      + map('/scheme', `var header = AuthenticationHeaderValue.Parse(context.Request.Headers["Authorization"]);\nif (header.Scheme != JwtBearerDefaults.AuthenticationScheme) { context.Response.StatusCode = 401; return; }\n${accept}`)
      + map('/result', `var result = await context.AuthenticateAsync();\nif (!result.Succeeded) { context.Response.StatusCode = 401; return; }\n${accept}`)
      + map('/result-null', `var result = await context.AuthenticateAsync();\nif (result == null) { context.Response.StatusCode = 401; return; }\n${accept}`)
      + map('/else', `if (context.User.Identity.IsAuthenticated) { ${accept} } else { context.Response.StatusCode = 401; }`)
      + `app.MapControllers();\napp.MapGrpcService<QuotesService>();\napp.Run();\n`,
    'raw/Feed.cs': `[AllowAnonymous]\n[Route("api/feed")]\npublic class FeedController : ControllerBase {\n  [Authorize]\n  [HttpGet("ws")]\n  public async Task Get() { using var ws = await HttpContext.WebSockets.AcceptWebSocketAsync(); }\n}\n[AllowAnonymous]\npublic class QuotesService : Quotes.QuotesBase {\n  [Authorize]\n  public override Task<Rep> Get(Req r, ServerCallContext c) => Task.FromResult(new Rep());\n}\n`,
  });
  assert.deepEqual(r.auth('raw'), { '/api/feed/ws': 'None', '/comment': 'None', '/else': 'JWT_Custom', '/result': 'Bearer_Header_Custom', '/result-null': 'None', '/scheme': 'None', '/told': 'None' });
  assert.deepEqual(r.auth('raw', 'gRPC'), { '/Quotes/Get': 'None' });
});

test('C#: a middleware that accepts sockets on several paths is several endpoints', async () => {
  const acc = 'using var ws = await context.WebSockets.AcceptWebSocketAsync();';
  const deny = 'if (!context.User.Identity.IsAuthenticated) { context.Response.StatusCode = 401; return; }';
  const r = await run({
    'multi/multi.csproj': csproj,
    'multi/Program.cs': `var app = WebApplication.CreateBuilder(args).Build();
app.UseWebSockets();
app.Use(async (context, next) => {
  if (context.Request.Path == "/ws/orders") { ${deny} ${acc} }
  else if (context.Request.Path == "/ws/prices") { ${acc} }
  else { await next(context); }
});
app.Use(async (context, next) => {
  switch (context.Request.Path.Value) {
    case "/sw/a": { ${deny} ${acc} break; }
    case "/sw/b":
    case "/sw/c": { ${acc} break; }
    default: await next(context); break;
  }
});
app.Use(async (context, next) => {
  var path = context.Request.Path.Value;
  if (path == "/or/a" || path == "/or/b") { ${acc} } else { await next(context); }
});
app.Run();
`,
  });
  assert.deepEqual(r.auth('multi'), { '/or/a': 'None', '/or/b': 'None', '/sw/a': 'Custom_Middleware', '/sw/b': 'None', '/sw/c': 'None', '/ws/orders': 'Custom_Middleware', '/ws/prices': 'None' });
  assert.deepEqual(r.coverage('multi'), [7, 7]);
});

test('Django Channels: who fills scope["user"] last decides, and route lists built up in pieces', async () => {
  const consumers = 'from channels.generic.websocket import AsyncWebsocketConsumer\n\nclass Late(AsyncWebsocketConsumer):\n    async def connect(self):\n        if not self.scope["user"].is_authenticated:\n            await self.close()\n            return\n        await self.accept()\n\nclass Open(AsyncWebsocketConsumer):\n    async def connect(self):\n        await self.accept()\n';
  const mw = 'from urllib.parse import parse_qs\nfrom channels.db import database_sync_to_async\nfrom django.contrib.auth.models import User\n\n@database_sync_to_async\ndef load(uid):\n    return User.objects.get(id=uid)\n\nclass QueryUserMiddleware:\n    def __init__(self, inner):\n        self.inner = inner\n\n    async def __call__(self, scope, receive, send):\n        qs = parse_qs(scope["query_string"].decode())\n        scope["user"] = await load(qs["user_id"][0])\n        return await self.inner(scope, receive, send)\n';
  const base = { 'requirements.txt': 'django\nchannels\n', 'manage.py': '', 'chat/__init__.py': '', 'chat/consumers.py': consumers, 'chat/mw.py': mw };
  const at = (dir: string, t: Tree): Tree => Object.fromEntries(Object.entries({ ...base, ...t }).map(([k, v]) => [`${dir}/${k}`, v]));
  const head = 'from django.urls import path\nfrom channels.auth import AuthMiddlewareStack\nfrom channels.routing import ProtocolTypeRouter, URLRouter\n';
  const r = await run({
    ...at('query', { 'chat/asgi.py': `${head}from chat.mw import QueryUserMiddleware\nfrom chat.consumers import Late\napplication = ProtocolTypeRouter({"websocket": AuthMiddlewareStack(QueryUserMiddleware(URLRouter([path("ws/x/", Late.as_asgi())])))})\n` }),
    ...at('outer', { 'chat/asgi.py': `${head}from chat.mw import QueryUserMiddleware\nfrom chat.consumers import Late\napplication = ProtocolTypeRouter({"websocket": QueryUserMiddleware(AuthMiddlewareStack(URLRouter([path("ws/x/", Late.as_asgi())])))})\n` }),
    ...at('pieces', {
      'chat/routing.py': 'from django.urls import path\nfrom chat import consumers\nwebsocket_urlpatterns = [path("ws/x/", consumers.Late.as_asgi())]\nwebsocket_urlpatterns += [path("ws/more/", consumers.Open.as_asgi())]\nwebsocket_urlpatterns.append(path("ws/appended/", consumers.Open.as_asgi()))\n',
      'chat/asgi.py': `${head}import chat.routing\napplication = ProtocolTypeRouter({"websocket": AuthMiddlewareStack(URLRouter([*chat.routing.websocket_urlpatterns]))})\n`,
    }),
  });
  assert.deepEqual(r.auth('query'), { '/ws/x': 'Unknown' });
  assert.match(r.ep('query|WS|/ws/x').authn.notes, /QueryUserMiddleware/);
  assert.deepEqual(r.auth('outer'), { '/ws/x': 'Session_Cookie' });
  assert.deepEqual(r.auth('pieces'), { '/ws/appended': 'None', '/ws/more': 'None', '/ws/x': 'Session_Cookie' });
  assert.deepEqual(r.coverage('pieces'), [3, 3]);
});

test('Starlette mounts and aiohttp resources: prefixes and paths kept in constants', async () => {
  const r = await run({
    'star/requirements.txt': 'starlette\n',
    'star/main.py': 'from starlette.applications import Starlette\nfrom starlette.routing import Mount, Router, WebSocketRoute\nWS = "/const"\n\nasync def ws(websocket):\n    await websocket.accept()\n\nsub = Router(routes=[WebSocketRoute("/feed", ws)])\nlater = [WebSocketRoute("/listed", ws)]\nthird = Router(routes=later)\napp = Starlette(routes=[Mount("/api", app=sub), Mount("/v2", routes=[WebSocketRoute(WS, ws)]), Mount("/v3", third)])\n',
    'aio/requirements.txt': 'aiohttp\n',
    'aio/app.py': 'from aiohttp import web\nWS_PATH = "/ws/const"\n\nasync def ws(request):\n    w = web.WebSocketResponse()\n    await w.prepare(request)\n    return w\n\napp = web.Application()\napp.router.add_resource("/ws/resource").add_route("GET", ws)\nres = app.router.add_resource("/ws/kept")\nres.add_route("*", ws)\napp.router.add_get(WS_PATH, ws)\napp.router.add_get(path_from_env(), ws)\n',
  });
  assert.deepEqual(r.auth('star'), { '/api/feed': 'None', '/v2/const': 'None', '/v3/listed': 'None' });
  assert.deepEqual(r.auth('aio'), { '/ws/const': 'None', '/ws/kept': 'None', '/ws/resource': 'None' });
  assert.deepEqual(r.coverage('aio'), [4, 3]);
});
