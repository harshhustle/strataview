/** gRPC servers in Python, Node.js and Java: one endpoint per method, and what their login checks are worth. */
import test from 'node:test';
import assert from 'node:assert/strict';
import { withTree, modelOf, type Tree } from './scan-tree.ts';

const { scan } = await import('../../cli/src/scan.ts');

const PROTO = `syntax = "proto3";
package shop.v1;
service Quotes {
  rpc GetQuote (GetQuoteRequest) returns (Quote);
  rpc WatchQuotes (GetQuoteRequest) returns (stream Quote);
}
message GetQuoteRequest { string symbol = 1; }
message Quote { int64 price = 1; }
`;
const bundle = (tree: Tree) => withTree({ 'proto/quotes.proto': PROTO, ...tree }, async (root) => (await scan(root, 'server')).bundle as any);
const GET = '/shop.v1.Quotes/GetQuote', WATCH = '/shop.v1.Quotes/WatchQuotes';
const mech = (b: any, path = GET) => b.endpoints.find((e: any) => e.path === path)?.authn.mechanism;
const note = (b: any, path = GET) => b.endpoints.find((e: any) => e.path === path)?.authn.notes ?? '';

test('a call is linked to the method of a Python, Node or Java server', async () => {
  const client: Tree = { 'web/requirements.txt': 'grpcio\nflask\n', 'web/app.py': 'import grpc\nimport quotes_pb2, quotes_pb2_grpc\nfrom flask import Flask\napp = Flask(__name__)\n@app.get("/q")\ndef q():\n    stub = quotes_pb2_grpc.QuotesStub(grpc.insecure_channel("quotes:50051"))\n    return str(stub.GetQuote(quotes_pb2.GetQuoteRequest(symbol="A")))\n' };
  for (const server of [py(), js(), java()]) {
    const edges = modelOf(await bundle({ ...client, ...server })).edges.filter((e) => e.protocol === 'gRPC');
    assert.deepEqual(edges.map((e) => [e.to_endpoint, e.status]), [[`quotes|POST|${GET}`, 'linked']]);
  }
});

// ---------------------------------------------------------------- Python

const py = (o: { server?: string; body?: string; more?: string; files?: Tree; imports?: string } = {}): Tree => ({
  'quotes/requirements.txt': 'grpcio==1.60\npyjwt\n',
  'quotes/server.py': `from concurrent import futures
import grpc, os, jwt
import quotes_pb2, quotes_pb2_grpc
${o.imports ?? ''}
SECRET = os.environ["JWT_SECRET"]
${o.more ?? ''}
class Quotes(quotes_pb2_grpc.QuotesServicer):
    def GetQuote(self, request, context):
${(o.body ?? 'pass').split('\n').map((l) => `        ${l}`).join('\n')}
        return quotes_pb2.Quote(price=1)

    def WatchQuotes(self, request, context):
        yield quotes_pb2.Quote(price=1)

    def helper(self, a, b):
        return a

def serve():
    ${o.server ?? 'server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))'}
    quotes_pb2_grpc.add_QuotesServicer_to_server(Quotes(), server)
    server.add_insecure_port("[::]:50051")
    server.start()

if __name__ == "__main__":
    serve()
`,
  ...o.files,
});
const withInterceptor = (cls: string) => py({ more: cls, server: 'server = grpc.server(futures.ThreadPoolExecutor(), interceptors=[AuthInterceptor()])' });

test('Python: a servicer gives one endpoint per method, open without a check', async () => {
  const b = await bundle(py());
  assert.deepEqual(b.endpoints.map((e: any) => [e.key, e.protocol, e.authn.mechanism]).sort(), [[`quotes|POST|${GET}`, 'gRPC', 'None'], [`quotes|POST|${WATCH}`, 'gRPC', 'None']]);
  const e = b.endpoints.find((x: any) => x.path === GET);
  assert.deepEqual(e.request_schema, [{ name: 'symbol', location: 'body' }]);
  assert.equal(e.handler.symbol, 'Quotes.GetQuote');
  assert.equal(b.services[0].framework, 'gRPC');
  assert.deepEqual(b.services[0].coverage.expected_endpoints, 2);
});

test('Python: interceptors that refuse, and ones that only look as if they did', async () => {
  const cls = (body: string, extra = '') => `class AuthInterceptor(grpc.ServerInterceptor):
    def __init__(self):
        def deny(request, context):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "no")
        self._deny = grpc.unary_unary_rpc_method_handler(deny)
${extra}
    def intercept_service(self, continuation, details):
${body.split('\n').map((l) => `        ${l}`).join('\n')}
`;
  const jwtCheck = 'meta = dict(details.invocation_metadata)\ntry:\n    jwt.decode(meta.get("authorization", ""), SECRET, algorithms=["HS256"])\nexcept jwt.PyJWTError:\n    return self._deny\nreturn continuation(details)';
  const [ok, fetchedFirst, noToken, exempt, other, logs, wraps, unaryOnly] = await Promise.all([
    cls(jwtCheck),
    cls(`handler = continuation(details)\n${jwtCheck.replace('return continuation(details)', 'return handler')}`),
    cls('token = dict(details.invocation_metadata).get("authorization")\nif token:\n    try:\n        jwt.decode(token, SECRET, algorithms=["HS256"])\n    except jwt.PyJWTError:\n        return self._deny\nreturn continuation(details)'),
    cls(`if details.method == "${GET}":\n    return continuation(details)\n${jwtCheck}`),
    cls(`if details.method in PUBLIC:\n    return continuation(details)\n${jwtCheck}`),
    cls('print(details.method)\nreturn continuation(details)'),
    cls('handler = continuation(details)\ndef guarded(request, context):\n    token = dict(context.invocation_metadata()).get("authorization")\n    try:\n        jwt.decode(token, SECRET, algorithms=["HS256"])\n    except jwt.PyJWTError:\n        context.abort(grpc.StatusCode.UNAUTHENTICATED, "no")\n    return handler.unary_unary(request, context)\nreturn grpc.unary_unary_rpc_method_handler(guarded)'),
    cls('handler = continuation(details)\nif handler.response_streaming:\n    return handler\ndef guarded(request, context):\n    jwt.decode(dict(context.invocation_metadata()).get("authorization"), SECRET, algorithms=["HS256"])\n    return handler.unary_unary(request, context)\nreturn grpc.unary_unary_rpc_method_handler(guarded)'),
  ].map((c) => bundle(withInterceptor(c))));
  assert.equal(mech(ok), 'JWT_Custom', note(ok));
  assert.match(note(ok), /gRPC interceptor/);
  assert.equal(mech(fetchedFirst), 'JWT_Custom', note(fetchedFirst));
  assert.equal(mech(noToken), 'None', note(noToken));
  assert.deepEqual([mech(exempt), mech(exempt, WATCH)], ['None', 'JWT_Custom'], note(exempt));
  assert.equal(mech(other), 'Unknown', note(other));
  assert.equal(mech(logs), 'None');
  assert.equal(mech(wraps), 'JWT_Custom', note(wraps));
  assert.equal(mech(unaryOnly, WATCH), 'None', note(unaryOnly, WATCH));
});

test('Python: checks inside a method, in a decorator, in a list that cannot be read, and client certificates', async () => {
  const [inside, sets, unread, deco, list, cert, mixed, aio] = await Promise.all([
    py({ body: 'token = dict(context.invocation_metadata()).get("authorization")\ntry:\n    jwt.decode(token, SECRET, algorithms=["HS256"])\nexcept Exception:\n    context.abort(grpc.StatusCode.UNAUTHENTICATED, "no")' }),
    py({ body: 'token = dict(context.invocation_metadata()).get("authorization")\nif token != os.environ["API_TOKEN"]:\n    context.set_code(grpc.StatusCode.UNAUTHENTICATED)\n    return quotes_pb2.Quote()' }),
    py({ body: 'if not self.gate.lets_in(context):\n    context.abort(grpc.StatusCode.UNAUTHENTICATED, "no")' }),
    py({ more: 'def logged(f):\n    def inner(self, request, context):\n        print("x")\n        return f(self, request, context)\n    return inner\n' }),
    py({ server: 'server = grpc.server(futures.ThreadPoolExecutor(), interceptors=load_interceptors())' }),
    Object.fromEntries(Object.entries(py()).map(([k, v]) => [k, typeof v === 'string' ? v.replace('server.add_insecure_port("[::]:50051")', 'server.add_secure_port("[::]:50051", grpc.ssl_server_credentials([(K, C)], root_certificates=CA, require_client_auth=True))') : v])),
    Object.fromEntries(Object.entries(py()).map(([k, v]) => [k, typeof v === 'string' ? v.replace('server.start()', 'server.add_secure_port("[::]:50052", grpc.ssl_server_credentials([(K, C)], root_certificates=CA, require_client_auth=True))\n    server.start()') : v])),
    py({ server: 'server = grpc.aio.server()' }),
  ].map(bundle));
  assert.equal(mech(inside), 'JWT_Custom', note(inside));
  assert.equal(mech(inside, WATCH), 'None');
  assert.equal(mech(sets), 'Bearer_Header_Custom', note(sets));
  assert.equal(mech(unread), 'Unknown', note(unread));
  assert.equal(mech(deco), 'None');
  assert.equal(mech(list), 'Unknown', note(list));
  assert.equal(mech(cert), 'mTLS_Client_Cert');
  assert.equal(mech(mixed), 'None');
  assert.equal(aio.endpoints.length, 2);
});

test('Python: a package that only calls gRPC services is not one', async () => {
  const b = await bundle({ 'tool/requirements.txt': 'grpcio\n', 'tool/main.py': 'import grpc\nimport quotes_pb2_grpc\nprint(quotes_pb2_grpc.QuotesStub(grpc.insecure_channel("quotes:1")).GetQuote(None))\n' });
  assert.deepEqual(b.services, []);
});

// ---------------------------------------------------------------- Node.js

const PKG = { name: 'quotes', dependencies: { '@grpc/grpc-js': '1', '@grpc/proto-loader': '0.7', jsonwebtoken: '9' } };
const js = (o: { impl?: string; opts?: string; more?: string; creds?: string } = {}): Tree => ({
  'quotes/package.json': PKG,
  'quotes/server.js': `const grpc = require('@grpc/grpc-js');
const loader = require('@grpc/proto-loader');
const jwt = require('jsonwebtoken');
const proto = grpc.loadPackageDefinition(loader.loadSync('../proto/quotes.proto')).shop.v1;
${o.more ?? ''}
function getQuote(call, callback) { callback(null, { price: 1 }); }
function watchQuotes(call) { call.write({ price: 1 }); call.end(); }
function main() {
  const server = new grpc.Server(${o.opts ?? ''});
  server.addService(proto.Quotes.service, ${o.impl ?? '{ getQuote, watchQuotes }'});
  server.bindAsync('0.0.0.0:50051', ${o.creds ?? 'grpc.ServerCredentials.createInsecure()'}, () => server.start());
}
main();
`,
});
const DENY = "callback({ code: grpc.status.UNAUTHENTICATED, message: 'no' })";

test('Node: addService gives one endpoint per method, from an object, a class or generated code', async () => {
  const [plain, cls, gen, client] = await Promise.all([
    js(),
    js({ more: 'class QuotesServer { getQuote(call, callback) { callback(null, {}); } watchQuotes(call) { call.end(); } }', impl: 'new QuotesServer()' }),
    { 'quotes/package.json': PKG, 'quotes/src/server.ts': `import { Server, ServerCredentials } from '@grpc/grpc-js';\nimport { QuotesService, IQuotesServer } from './gen/quotes_grpc_pb';\nconst impl: IQuotesServer = {\n  getQuote: (call, callback) => { callback(null, {} as any); },\n  watchQuotes(call) { call.end(); },\n};\nconst server = new Server();\nserver.addService(QuotesService, impl);\n` },
    { 'tool/package.json': PKG, 'tool/index.js': "const grpc = require('@grpc/grpc-js');\nconst c = new proto.Quotes('quotes:1', grpc.credentials.createInsecure());\nc.getQuote({}, () => {});\n" },
  ].map((t) => bundle(t as Tree)));
  for (const b of [plain, cls, gen]) assert.deepEqual(b.endpoints.map((e: any) => [e.key, e.protocol, e.authn.mechanism]).sort(), [[`quotes|POST|${GET}`, 'gRPC', 'None'], [`quotes|POST|${WATCH}`, 'gRPC', 'None']]);
  assert.deepEqual(plain.endpoints.find((e: any) => e.path === GET).request_schema, [{ name: 'symbol', location: 'body' }]);
  assert.equal(plain.services[0].framework, 'gRPC');
  assert.equal(plain.services[0].coverage.expected_endpoints, 2);
  assert.deepEqual(client.services, []);
});

test('Node: checks in the method and in a wrapper around it', async () => {
  const token = "const token = call.metadata.get('authorization')[0];";
  const guard = (body: string) => `function withAuth(handler) { return (call, callback) => { ${body} }; }`;
  const wrap = '{ getQuote: withAuth(getQuote), watchQuotes }';
  const own = (body: string) => js({ impl: `{ getQuote(call, callback) { ${body} }, watchQuotes }` });
  const [inside, optional, decoded, forgot, wrapped, wrappedOptional, logged, unread] = await Promise.all([
    own(`${token} try { jwt.verify(token, process.env.SECRET); } catch (e) { return ${DENY}; } callback(null, {});`),
    own(`${token} if (token) { try { jwt.verify(token, process.env.SECRET); } catch (e) { return ${DENY}; } } callback(null, {});`),
    own(`${token} if (!token) return ${DENY}; const user = jwt.decode(token); callback(null, { user });`),
    own('callback(null, { trace: call.metadata.get("x-trace")[0] });'),
    js({ more: guard(`${token} try { jwt.verify(token, process.env.SECRET); } catch (e) { return ${DENY}; } return handler(call, callback);`), impl: wrap }),
    js({ more: guard(`${token} if (token && token !== process.env.API_TOKEN) return ${DENY}; return handler(call, callback);`), impl: wrap }),
    js({ more: guard('console.log(call.getPath()); return handler(call, callback);'), impl: wrap }),
    own(`if (!gate.allows(call)) return ${DENY}; callback(null, {});`),
  ].map((t) => bundle(t)));
  assert.equal(mech(inside), 'JWT_Custom', note(inside));
  assert.equal(mech(inside, WATCH), 'None');
  assert.equal(mech(optional), 'None', note(optional));
  assert.notEqual(mech(decoded), 'JWT_Custom', note(decoded));
  assert.equal(mech(forgot), 'None', note(forgot));
  assert.equal(mech(wrapped), 'JWT_Custom', note(wrapped));
  assert.equal(mech(wrapped, WATCH), 'None');
  assert.equal(mech(wrappedOptional), 'None', note(wrappedOptional));
  assert.equal(mech(logged), 'None', note(logged));
  assert.equal(mech(unread), 'Unknown', note(unread));
});

test('Node: server interceptors', async () => {
  const icpt = (meta: string, first = '') => `function auth(method, call) {
  ${first}
  return new grpc.ServerInterceptingCall(call, {
    start(next) {
      next({ onReceiveMetadata(metadata, mdNext) { ${meta} } });
    },
  });
}`;
  const check = "const token = metadata.get('authorization')[0]; try { jwt.verify(token, process.env.SECRET); } catch (e) { call.sendStatus({ code: grpc.status.UNAUTHENTICATED, details: 'no' }); return; } mdNext(metadata);";
  const on = { opts: '{ interceptors: [auth] }' };
  const [ok, built, lax, skip, log, unread, cert] = await Promise.all([
    js({ ...on, more: icpt(check) }),
    js({ ...on, more: `function auth(method, call) { const listener = new grpc.ServerListenerBuilder().withOnReceiveMetadata((metadata, mdNext) => { ${check} }).build(); const responder = new grpc.ResponderBuilder().withStart((next) => { next(listener); }).build(); return new grpc.ServerInterceptingCall(call, responder); }` }),
    js({ ...on, more: icpt(check.replace(' return; }', ' }')) }),
    js({ ...on, more: icpt(check, `if (method.path === '${GET}') return new grpc.ServerInterceptingCall(call);`) }),
    js({ ...on, more: icpt('console.log(metadata); mdNext(metadata);') }),
    js({ opts: 'loadOptions()' }),
    js({ creds: 'grpc.ServerCredentials.createSsl(ca, [{ private_key: k, cert_chain: c }], true)' }),
  ].map((t) => bundle(t)));
  assert.equal(mech(ok), 'JWT_Custom', note(ok));
  assert.equal(mech(ok, WATCH), 'JWT_Custom');
  assert.equal(mech(built), 'JWT_Custom', note(built));
  assert.notEqual(mech(lax), 'JWT_Custom', note(lax));
  assert.deepEqual([mech(skip), mech(skip, WATCH)], ['None', 'JWT_Custom'], note(skip));
  assert.equal(mech(log), 'None', note(log));
  assert.equal(mech(unread), 'Unknown', note(unread));
  assert.equal(mech(cert), 'mTLS_Client_Cert', note(cert));
});

const nest = (o: { main?: string; ctl?: string; mod?: string; guard?: string; deps?: any } = {}): Tree => ({
  'quotes/package.json': { name: 'quotes', dependencies: { '@nestjs/core': '10', '@nestjs/common': '10', '@nestjs/microservices': '10', '@grpc/grpc-js': '1', jsonwebtoken: '9' } },
  'quotes/src/main.ts': `import { NestFactory } from '@nestjs/core';\nimport { Transport } from '@nestjs/microservices';\nimport { AppModule } from './app.module';\nasync function bootstrap() {\n  ${o.main ?? "const app = await NestFactory.createMicroservice(AppModule, { transport: Transport.GRPC, options: { package: 'shop.v1', protoPath: 'q.proto' } });\n  await app.listen();"}\n}\nbootstrap();\n`,
  'quotes/src/app.module.ts': `import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\nimport { QuotesController } from './quotes.controller';\nimport { AuthGuard } from './auth.guard';\n@Module({ controllers: [QuotesController], providers: [${o.mod ?? ''}] })\nexport class AppModule {}\n`,
  'quotes/src/auth.guard.ts': `import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';\nimport { RpcException } from '@nestjs/microservices';\nimport * as jwt from 'jsonwebtoken';\n@Injectable()\nexport class AuthGuard implements CanActivate {\n  canActivate(context: ExecutionContext) {\n    ${o.guard ?? "const metadata = context.switchToRpc().getContext();\n    const token = metadata.get('authorization')[0];\n    try { jwt.verify(token, process.env.SECRET); return true; } catch (e) { throw new RpcException('no'); }"}\n  }\n}\n`,
  'quotes/src/quotes.controller.ts': `import { Controller, UseGuards } from '@nestjs/common';\nimport { GrpcMethod } from '@nestjs/microservices';\nimport { AuthGuard } from './auth.guard';\n@Controller()\nexport class QuotesController {\n  ${o.ctl ?? ''}\n  @GrpcMethod('Quotes', 'GetQuote')\n  getQuote(data: { symbol: string }) { return { price: 1 }; }\n  @GrpcMethod('Quotes')\n  watchQuotes(data: any) { return null; }\n}\n`,
});
const G = '{ provide: APP_GUARD, useClass: AuthGuard }';
const HTTP = "const app = await NestFactory.create(AppModule);\n  app.connectMicroservice({ transport: Transport.GRPC, options: {} }INHERIT);\n  await app.startAllMicroservices(); await app.listen(3000);";
test('NestJS: @GrpcMethod, guards on the method and global guards', async () => {
  const [open, guarded, loose, global, hybrid, inherits] = await Promise.all([
    nest(), nest({ ctl: '@UseGuards(AuthGuard)' }), nest({ ctl: '@UseGuards(AuthGuard)', guard: "const token = context.switchToRpc().getContext().get('authorization')[0];\n    if (token) jwt.verify(token, process.env.SECRET);\n    return true;" }),
    nest({ mod: G }), nest({ mod: G, main: HTTP.replace('INHERIT', '') }), nest({ mod: G, main: HTTP.replace('INHERIT', ', { inheritAppConfig: true }') }),
  ].map((t) => bundle(t)));
  assert.deepEqual(open.endpoints.map((e: any) => [e.path, e.protocol, e.authn.mechanism]).sort(), [[GET, 'gRPC', 'None'], [WATCH, 'gRPC', 'None']]);
  assert.deepEqual([mech(guarded), mech(guarded, WATCH)], ['JWT_Custom', 'None'], note(guarded));
  assert.equal(mech(loose), 'None', note(loose));
  assert.equal(mech(global), 'JWT_Custom', note(global));
  assert.equal(mech(hybrid), 'None', note(hybrid));
  assert.match(note(hybrid), /inheritAppConfig/);
  assert.equal(mech(inherits), 'JWT_Custom', note(inherits));
});

// ---------------------------------------------------------------- Java

const GRADLE = "dependencies { implementation 'io.grpc:grpc-netty-shaded:1.60.0'\n implementation 'com.auth0:java-jwt:4.0' }\n";
const IMPORTS = 'import io.grpc.*;\nimport io.grpc.stub.StreamObserver;\nimport shop.v1.*;\n';
const SVC = (o: { anns?: string; body?: string; method?: string; imports?: string } = {}) => `package shop;\n${IMPORTS}${o.imports ?? ''}\n${o.anns ?? ''}\npublic class QuotesService extends QuotesGrpc.QuotesImplBase {
  ${o.method ?? ''}
  @Override public void getQuote(GetQuoteRequest req, StreamObserver<Quote> out) { ${o.body ?? ''} out.onNext(Quote.newBuilder().build()); out.onCompleted(); }
  @Override public void watchQuotes(GetQuoteRequest req, StreamObserver<Quote> out) { out.onCompleted(); }
  private void helper(String s) {}
}\n`;
const AUTH = (body: string, more = '', anns = '') => `package shop;\n${IMPORTS}import com.auth0.jwt.JWT;\nimport java.util.*;\n${anns}\npublic class AuthInterceptor implements ServerInterceptor {
  static final Metadata.Key<String> TOKEN = Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
  static final Metadata.Key<String> TRACE = Metadata.Key.of("x-trace-id", Metadata.ASCII_STRING_MARSHALLER);
  ${more}
  @Override public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers, ServerCallHandler<Q, R> next) {
    ${body}
  }
}\n`;
const NONE = 'return new ServerCall.Listener<Q>() {};';
const CHECK = `String token = headers.get(TOKEN);
    if (token == null) { call.close(Status.UNAUTHENTICATED.withDescription("no"), new Metadata()); ${NONE} }
    try { JWT.require(ALG).build().verify(token); } catch (Exception e) { call.close(Status.UNAUTHENTICATED, new Metadata()); ${NONE} }
    return next.startCall(call, headers);`;
const java = (o: { chain?: string; main?: string; svc?: string; auth?: string; files?: Tree } = {}): Tree => ({
  'quotes/build.gradle': GRADLE,
  'quotes/src/main/java/shop/QuotesService.java': o.svc ?? SVC(),
  ...(o.auth ? { 'quotes/src/main/java/shop/AuthInterceptor.java': o.auth } : {}),
  'quotes/src/main/java/shop/Main.java': `package shop;\n${IMPORTS}public class Main {\n  public static void main(String[] a) throws Exception {\n    ${o.main ?? `Server server = ServerBuilder.forPort(50051).addService(new QuotesService())${o.chain ?? ''}.build();\n    server.start();`}\n  }\n}\n`,
  ...o.files,
});

test('Java: a service class gives one endpoint per method it implements', async () => {
  const b = await bundle(java());
  assert.deepEqual(b.endpoints.map((e: any) => [e.key, e.protocol, e.authn.mechanism]).sort(), [[`quotes|POST|${GET}`, 'gRPC', 'None'], [`quotes|POST|${WATCH}`, 'gRPC', 'None']]);
  const e = b.endpoints.find((x: any) => x.path === GET);
  assert.deepEqual(e.request_schema, [{ name: 'symbol', location: 'body' }]);
  assert.equal(e.handler.symbol, 'QuotesService.getQuote');
  assert.equal(b.services[0].framework, 'gRPC');
  assert.equal(b.services[0].coverage.expected_endpoints, 2);
});

test('Java: interceptors that refuse, and ones that only look as if they did', async () => {
  const on = { chain: '.intercept(new AuthInterceptor())' };
  const skip = (cond: string) => AUTH(`if (${cond}) return next.startCall(call, headers);\n    ${CHECK}`, 'static final Set<String> OPEN = Set.of(QuotesGrpc.getGetQuoteMethod().getFullMethodName());');
  const [ok, optional, noReturn, trace, exempt, constant, bare, part, unread, late, everybody, log] = await Promise.all([
    AUTH(CHECK),
    AUTH(`String token = headers.get(TOKEN);\n    if (token != null) { try { JWT.require(ALG).build().verify(token); } catch (Exception e) { call.close(Status.UNAUTHENTICATED, new Metadata()); ${NONE} } }\n    return next.startCall(call, headers);`),
    AUTH('String token = headers.get(TOKEN);\n    if (token == null) { call.close(Status.UNAUTHENTICATED, new Metadata()); }\n    return next.startCall(call, headers);'),
    AUTH('String t = headers.get(TRACE);\n    if (t == null) { t = "new"; }\n    return next.startCall(call, headers);'),
    skip(`call.getMethodDescriptor().getFullMethodName().equals("shop.v1.Quotes/GetQuote")`),
    skip('OPEN.contains(call.getMethodDescriptor().getFullMethodName())'),
    skip('"GetQuote".equals(call.getMethodDescriptor().getBareMethodName())'),
    skip('call.getMethodDescriptor().getFullMethodName().substring(15).equals("GetQuote")'),
    AUTH(`if (!gate.letsIn(call)) { call.close(Status.PERMISSION_DENIED, new Metadata()); ${NONE} }\n    return next.startCall(call, headers);`),
    AUTH('return new ForwardingServerCallListener.SimpleForwardingServerCallListener<Q>(next.startCall(call, headers)) {\n      @Override public void onHalfClose() { if (headers.get(TOKEN) == null) { call.close(Status.UNAUTHENTICATED, new Metadata()); return; } super.onHalfClose(); }\n    };'),
    AUTH(`call.close(Status.UNAUTHENTICATED, new Metadata()); ${NONE}`),
    AUTH('System.out.println(call.getMethodDescriptor().getFullMethodName());\n    return next.startCall(call, headers);'),
  ].map((auth) => bundle(java({ ...on, auth }))));
  assert.equal(mech(ok), 'JWT_Custom', note(ok));
  assert.equal(mech(optional), 'None', note(optional));
  assert.equal(mech(noReturn), 'None', note(noReturn));
  assert.equal(mech(trace), 'None', note(trace));
  for (const [n, b] of Object.entries({ exempt, constant, bare })) assert.deepEqual([mech(b), mech(b, WATCH)], ['None', 'JWT_Custom'], `${n}: ${note(b)} / ${note(b, WATCH)}`);
  assert.equal(mech(part), 'Unknown', note(part));
  assert.equal(mech(unread), 'Unknown', note(unread));
  assert.equal(mech(late), 'Unknown', note(late));
  assert.notEqual(mech(everybody), 'JWT_Custom', note(everybody));
  assert.equal(mech(log), 'None', note(log));
});

test('Java: which server, which interceptors', async () => {
  const auth = AUTH(CHECK);
  const [wrapped, builder, lambda, list, unused, two, unknown, body, cert] = await Promise.all([
    java({ auth, main: 'Server s = ServerBuilder.forPort(1).addService(ServerInterceptors.intercept(new QuotesService(), new AuthInterceptor())).build();' }),
    java({ auth, main: 'ServerBuilder<?> b = ServerBuilder.forPort(1);\n    b.addService(new QuotesService());\n    b.intercept(new AuthInterceptor());\n    b.build().start();' }),
    java({ main: 'ServerInterceptor i = new ServerInterceptor() { public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers, ServerCallHandler<Q, R> next) { return next.startCall(call, headers); } };\n    Server s = ServerBuilder.forPort(1).addService(new QuotesService()).intercept(i).build();' }),
    java({ auth, main: 'ServerBuilder<?> b = ServerBuilder.forPort(1).addService(new QuotesService());\n    for (ServerInterceptor i : load()) b.intercept(i);\n    b.build().start();' }),
    java({ auth }),
    java({ auth, main: 'Server s = ServerBuilder.forPort(1).addService(new QuotesService()).intercept(new AuthInterceptor()).build();\n    Server t = ServerBuilder.forPort(2).addService(new QuotesService()).build();' }),
    java({ main: 'System.out.println("no server");' }),
    java({ svc: SVC({ body: 'if (USER.get() == null) { out.onError(Status.UNAUTHENTICATED.asRuntimeException()); return; }' }) }),
    java({ main: 'Server s = NettyServerBuilder.forPort(1).sslContext(GrpcSslContexts.forServer(c, k).trustManager(ca).clientAuth(ClientAuth.REQUIRE).build()).addService(new QuotesService()).build();' }),
  ].map((t) => bundle(t)));
  assert.equal(mech(wrapped), 'JWT_Custom', note(wrapped));
  assert.equal(mech(builder), 'JWT_Custom', note(builder));
  assert.equal(mech(lambda), 'None', note(lambda));
  assert.equal(mech(list), 'Unknown', note(list));
  assert.equal(mech(unused), 'None', note(unused));
  assert.equal(mech(two), 'None', note(two));
  assert.equal(mech(unknown), 'Unknown', note(unknown));
  assert.deepEqual([mech(body), mech(body, WATCH)], ['Unknown', 'None'], note(body));
  assert.equal(mech(cert), 'mTLS_Client_Cert', note(cert));
});

test('Java: Spring starters and Quarkus', async () => {
  const boot = { 'quotes/src/main/java/shop/Main.java': 'package shop;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n@SpringBootApplication\npublic class Main {}\n' };
  const spring = (anns: string, files: Tree = {}, method = ''): Tree => java({ svc: SVC({ anns, method, imports: 'import net.devh.boot.grpc.server.service.GrpcService;\n' }), files: { ...boot, ...files } });
  const A = 'quotes/src/main/java/shop/AuthInterceptor.java', C = 'quotes/src/main/java/shop/Conf.java';
  const conf = (body: string, anns = '') => `package shop;\n${IMPORTS}@Configuration ${anns}\npublic class Conf {\n  ${body}\n}\n`;
  const quarkus = (anns: string): Tree => ({ 'quotes/build.gradle': "dependencies { implementation 'io.quarkus:quarkus-grpc' }", 'quotes/src/main/java/shop/QuotesService.java': `package shop;\nimport io.quarkus.grpc.GrpcService;\nimport io.smallrye.mutiny.Uni;\nimport io.smallrye.mutiny.Multi;\n@GrpcService\npublic class QuotesService implements Quotes {\n  ${anns}\n  public Uni<Quote> getQuote(GetQuoteRequest r) { return null; }\n  public Multi<Quote> watchQuotes(GetQuoteRequest r) { return null; }\n}\n` });
  const micronaut = java({ auth: AUTH(CHECK, '', '@Singleton'), svc: SVC({ anns: '@Singleton' }), main: 'Micronaut.run(Main.class);', files: { 'quotes/build.gradle': "dependencies { implementation 'io.micronaut.grpc:micronaut-grpc-server-runtime' }" } });
  const mn = await bundle(micronaut);
  assert.equal(mech(mn), 'JWT_Custom', note(mn));
  const [plain, listed, global, bean, off, enabled, rules, q, qr] = await Promise.all([
    spring('@GrpcService'),
    spring('@GrpcService(interceptors = { AuthInterceptor.class })', { [A]: AUTH(CHECK) }),
    spring('@GrpcService', { [A]: AUTH(CHECK, '', '@GrpcGlobalServerInterceptor') }),
    spring('@GrpcService', { [A]: AUTH(CHECK), [C]: conf('@GrpcGlobalServerInterceptor ServerInterceptor auth() { return new AuthInterceptor(); }') }),
    spring('@GrpcService', { [C]: conf('') }, '@PreAuthorize("hasRole(\'ADMIN\')")'),
    spring('@GrpcService', { [C]: conf('', '@EnableMethodSecurity') }, '@PreAuthorize("hasRole(\'ADMIN\')")'),
    spring('@GrpcService', { [C]: conf('@Bean GrpcSecurityMetadataSource rules() { return null; }') }),
    quarkus(''), quarkus('@RolesAllowed("admin")'),
  ].map((t) => bundle(t as Tree)));
  assert.equal(plain.endpoints.length, 2);
  assert.equal(mech(plain), 'None', note(plain));
  assert.equal(mech(listed), 'JWT_Custom', note(listed));
  assert.equal(mech(global), 'JWT_Custom', note(global));
  assert.equal(mech(bean), 'JWT_Custom', note(bean));
  assert.equal(mech(off), 'Unknown', note(off));
  assert.deepEqual([mech(enabled), mech(enabled, WATCH)], ['Custom_Filter', 'None'], note(enabled));
  assert.equal(mech(rules), 'Unknown', note(rules));
  assert.deepEqual(q.endpoints.map((e: any) => [e.path, e.authn.mechanism]).sort(), [[GET, 'None'], [WATCH, 'None']]);
  assert.deepEqual([mech(qr), mech(qr, WATCH)], ['Custom_Filter', 'None'], note(qr));
  assert.deepEqual(qr.endpoints.find((e: any) => e.path === GET).authz.rules, ['admin']);
});
