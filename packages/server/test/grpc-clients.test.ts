/** gRPC client calls in each language: which method is called, at what address, and which service it links to. */
import test from 'node:test';
import assert from 'node:assert/strict';
import { withTree, modelOf, type Tree } from './scan-tree.ts';
import { parseProto } from '../../cli/src/grpc.ts';

const { scan } = await import('../../cli/src/scan.ts');

const PROTO = `syntax = "proto3";
package shop.v1; // see "https://example.com/{docs}"
import "google/api/annotations.proto";
service Quotes {
  rpc GetQuote (GetQuoteRequest) returns (Quote) {
    option (google.api.http) = { get: "/v1/quotes/{symbol}" additional_bindings { get: "/v1/q/{symbol}" } };
  }
  rpc WatchQuotes (stream GetQuoteRequest) returns (stream Quote);
}
service Ledger { rpc AddEntry (Entry) returns (Quote); }
message GetQuoteRequest { string symbol = 1; string account_id = 2; }
message Entry { string iban = 1; }
message Quote { int64 price = 1; }
`;
const GOMOD = (name: string) => `module acme/${name}\n\ngo 1.22\n\nrequire (\n\tgoogle.golang.org/grpc v1.64.0\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n`;
const SERVER: Tree = {
  'proto/quotes.proto': PROTO,
  'quotes/go.mod': GOMOD('quotes'),
  'quotes/main.go': `package main

import (
	"context"
	"net"

	pb "acme/genproto/shop"
	"google.golang.org/grpc"
)

type server struct{ pb.UnimplementedQuotesServer }

func (s *server) GetQuote(ctx context.Context, in *pb.GetQuoteRequest) (*pb.Quote, error) { return &pb.Quote{}, nil }
func (s *server) WatchQuotes(stream pb.Quotes_WatchQuotesServer) error { return nil }

func main() {
	lis, _ := net.Listen("tcp", ":50051")
	s := grpc.NewServer()
	pb.RegisterQuotesServer(s, &server{})
	s.Serve(lis)
}
`,
};
/** Scans a client next to the quotes service and returns its gRPC calls with where they link. */
async function client(tree: Tree, opts: { server?: boolean; proto?: boolean } = {}) {
  const b = await withTree({ 'proto/quotes.proto': PROTO, ...tree }, async (root) => {
    if (opts.proto === false) (await import('node:fs')).rmSync(`${root}/proto`, { recursive: true });
    return (await scan(root, 'client')).bundle as any;
  });
  const s = opts.server === false ? null : await withTree(SERVER, async (root) => (await scan(root, 'server')).bundle as any);
  const m = modelOf(...(s ? [b, s] : [b]));
  const calls = b.outbound_calls.filter((c: any) => c.protocol === 'gRPC');
  return {
    b, m, calls,
    /** "endpoint | url -> target" */
    links: calls.map((c: any) => { const e = m.edges.find((x) => x.call_key === c.key)!; return `${c.source_endpoint?.split('|').slice(1).join(' ') ?? '-'} | ${c.url_template} -> ${e.to_endpoint ?? e.to_service ?? `${e.status}${e.target_host ? ` ${e.target_host}` : ''}`}`; }).sort(),
    edges: calls.map((c: any) => m.edges.find((x) => x.call_key === c.key)!),
  };
}
const QUOTE = 'quotes|POST|/shop.v1.Quotes/GetQuote';

test('proto files: nested options, URLs in strings and comments do not hide a service', () => {
  const p = parseProto('q.proto', PROTO);
  assert.deepEqual(p.services.map((s) => [s.full, [...s.methods.keys()]]), [['shop.v1.Quotes', ['GetQuote', 'WatchQuotes']], ['shop.v1.Ledger', ['AddEntry']]]);
  assert.deepEqual(p.fields.get('GetQuoteRequest'), ['symbol', 'account_id']);
});

test('Go: connection kept in a struct, filled by a helper, address from the environment through another helper', async () => {
  const r = await client({
    'web/go.mod': GOMOD('web'),
    'web/main.go': `package main

import (
	"context"
	"os"

	pb "acme/genproto/shop"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type frontend struct {
	quotesAddr string
	quotesConn *grpc.ClientConn
}

func mustMapEnv(target *string, envKey string) {
	v := os.Getenv(envKey)
	if v == "" { panic(envKey) }
	*target = v
}
func mustConn(ctx context.Context, conn **grpc.ClientConn, addr string) {
	var err error
	*conn, err = grpc.DialContext(ctx, addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil { panic(err) }
}

func main() {
	fe := new(frontend)
	mustMapEnv(&fe.quotesAddr, "QUOTES_SERVICE_ADDR")
	mustConn(context.Background(), &fe.quotesConn, fe.quotesAddr)
	r := gin.Default()
	r.GET("/quote/:symbol", fe.quote)
	r.Run(":8080")
}
`,
    'web/handlers.go': `package main

import (
	pb "acme/genproto/shop"
	"github.com/gin-gonic/gin"
)

func (fe *frontend) quote(c *gin.Context) {
	q, _ := pb.NewQuotesClient(fe.quotesConn).GetQuote(c, &pb.GetQuoteRequest{Symbol: c.Param("symbol")})
	c.JSON(200, q)
}
`,
    'web/Dockerfile': 'FROM scratch\nENV QUOTES_SERVICE_ADDR=dns:///quotes:50051\n',
  });
  assert.deepEqual(r.links, [`GET /quote/{symbol} | grpc://\${env:QUOTES_SERVICE_ADDR}/shop.v1.Quotes/GetQuote -> ${QUOTE}`]);
  assert.equal(r.calls[0].tls, false);
  assert.deepEqual(r.calls[0].request_fields.map((f: any) => f.name), ['symbol', 'account_id']);
});

test('Go: a stub field typed by its interface, set in a constructor; lookalike clients are left alone', async () => {
  const r = await client({
    'web/go.mod': GOMOD('web'),
    'web/main.go': `package main

import (
	"net/http"

	pb "acme/genproto/shop"
	"acme/web/redis"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type handler struct {
	quotes pb.QuotesClient
	cache  *redis.Client
}

func newHandler(q pb.QuotesClient) *handler { return &handler{quotes: q, cache: redis.NewCacheClient("cache:6379")} }

func (h *handler) get(c *gin.Context) {
	h.cache.GetQuote(c, "x")
	q, _ := h.quotes.GetQuote(c, &pb.GetQuoteRequest{})
	c.JSON(200, q)
}

func main() {
	conn, _ := grpc.NewClient("quotes.prod.svc.cluster.local:50051", grpc.WithTransportCredentials(credentials.NewTLS(nil)))
	h := newHandler(pb.NewQuotesClient(conn))
	r := gin.Default()
	r.GET("/q", h.get)
	http.ListenAndServe(":80", r)
}
`,
  });
  assert.deepEqual(r.links, [`GET /q | grpcs://quotes.prod.svc.cluster.local:50051/shop.v1.Quotes/GetQuote -> ${QUOTE}`]);
  assert.equal(r.edges[0].tls, true);
});

test('Python: stub on self, channel passed in, default address in the environment; an unrelated stub is no call', async () => {
  const r = await client({
    'web/requirements.txt': 'flask\ngrpcio\n',
    'web/app.py': `import os
import grpc
from flask import Flask
from quotes_client import QuotesGateway
app = Flask(__name__)
channel = grpc.insecure_channel(os.environ.get("QUOTES_ADDR", "localhost:50051"))
gateway = QuotesGateway(channel)

class Local:
    def GetQuote(self, x):
        return x

@app.route("/q")
def quote():
    Local().GetQuote(1)
    return str(gateway.fetch("A"))
`,
    'web/quotes_client.py': `import quotes_pb2
import quotes_pb2_grpc

class QuotesGateway:
    def __init__(self, channel):
        self.stub = quotes_pb2_grpc.QuotesStub(channel)

    def fetch(self, symbol):
        return self.stub.GetQuote(quotes_pb2.GetQuoteRequest(symbol=symbol), timeout=3)
`,
    'web/warmup.py': `import grpc
import quotes_pb2_grpc

def run(host, port):
    with grpc.secure_channel(f"{host}:{port}", grpc.ssl_channel_credentials()) as ch:
        for q in quotes_pb2_grpc.QuotesStub(ch).WatchQuotes(iter([])):
            print(q)

run("quotes", 50051)
`,
  });
  assert.deepEqual(r.links, [
    '- | grpcs://quotes:50051/shop.v1.Quotes/WatchQuotes -> quotes|POST|/shop.v1.Quotes/WatchQuotes',
    `GET /q | grpc://\${env:QUOTES_ADDR:localhost:50051}/shop.v1.Quotes/GetQuote -> ${QUOTE}`,
  ]);
  // localhost says nothing about the target: the method name does
  assert.match(r.edges.find((e: any) => e.from_endpoint)!.resolution.join(' '), /only service that implements/);
});

test('Node: dynamically loaded package, promisified and callback calls, a wrapper module', async () => {
  const r = await client({
    'web/package.json': { name: 'web', dependencies: { express: '4', '@grpc/grpc-js': '1', '@grpc/proto-loader': '0.7' } },
    'web/quotes.js': `const grpc = require('@grpc/grpc-js');
const loader = require('@grpc/proto-loader');
const { promisify } = require('util');
const proto = grpc.loadPackageDefinition(loader.loadSync('../proto/quotes.proto')).shop.v1;
const client = new proto.Quotes(process.env.QUOTES_URL || 'quotes:50051', grpc.credentials.createInsecure());
const getQuote = promisify(client.getQuote).bind(client);
exports.fetchQuote = async (symbol) => getQuote({ symbol });
exports.ledger = new proto.Ledger('ledger.internal:9000', grpc.credentials.createSsl());
`,
    'web/index.js': `const express = require('express');
const { fetchQuote, ledger } = require('./quotes');
const app = express();
app.get('/q/:s', async (req, res) => { res.json(await fetchQuote(req.params.s)); });
app.post('/entries', (req, res) => { ledger.addEntry({ iban: req.body.iban }, (err, r) => res.json(r)); });
app.listen(3000);
`,
  });
  assert.deepEqual(r.links, [
    `GET /q/{s} | grpc://\${env:QUOTES_URL:quotes:50051}/shop.v1.Quotes/GetQuote -> ${QUOTE}`,
    'POST /entries | grpcs://ledger.internal:9000/shop.v1.Ledger/AddEntry -> unmapped ledger.internal',
  ]);
});

test('NestJS: ClientGrpc from a registered module', async () => {
  const r = await client({
    'web/package.json': { name: 'web', dependencies: { '@nestjs/core': '10', '@nestjs/common': '10', '@nestjs/microservices': '10', '@grpc/grpc-js': '1' } },
    'web/src/main.ts': `import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nasync function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000); }\nbootstrap();\n`,
    'web/src/app.module.ts': `import { Module } from '@nestjs/common';
import { ClientsModule, Transport } from '@nestjs/microservices';
import { QuotesController } from './quotes.controller';
@Module({
  imports: [ClientsModule.register([{ name: 'QUOTES', transport: Transport.GRPC, options: { url: 'quotes:50051', package: 'shop.v1', protoPath: 'quotes.proto' } }])],
  controllers: [QuotesController],
})
export class AppModule {}
`,
    'web/src/quotes.controller.ts': `import { Controller, Get, Inject, Param, OnModuleInit } from '@nestjs/common';
import { ClientGrpc } from '@nestjs/microservices';
interface QuotesService { getQuote(x: { symbol: string }): any }
@Controller('quotes')
export class QuotesController implements OnModuleInit {
  private quotes: QuotesService;
  constructor(@Inject('QUOTES') private readonly client: ClientGrpc) {}
  onModuleInit() { this.quotes = this.client.getService<QuotesService>('Quotes'); }
  @Get(':symbol')
  one(@Param('symbol') symbol: string) { return this.quotes.getQuote({ symbol }); }
}
`,
  });
  assert.deepEqual(r.links, [`GET /quotes/{symbol} | grpc://quotes:50051/shop.v1.Quotes/GetQuote -> ${QUOTE}`]);
});

const CSPROJ = '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Grpc.Net.ClientFactory" Version="2.63.0" /><Protobuf Include="..\\proto\\quotes.proto" GrpcServices="Client" /></ItemGroup></Project>';
test('C#: a client from the factory injected into a controller, and a channel made by hand', async () => {
  const r = await client({
    'Web/Web.csproj': CSPROJ,
    'Web/appsettings.json': { Grpc: { Quotes: 'https://quotes:5001' } },
    'Web/Program.cs': `var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddGrpcClient<Quotes.QuotesClient>(o => { o.Address = new Uri(builder.Configuration["Grpc:Quotes"]!); });
var app = builder.Build();
app.MapControllers();
app.Run();
`,
    'Web/QuotesController.cs': `using Grpc.Net.Client;
using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("quotes")]
public class QuotesController : ControllerBase
{
    private readonly Quotes.QuotesClient _quotes;
    public QuotesController(Quotes.QuotesClient quotes) { _quotes = quotes; }

    [HttpGet("{symbol}")]
    public async Task<IActionResult> Get(string symbol) => Ok(await _quotes.GetQuoteAsync(new GetQuoteRequest { Symbol = symbol }));

    [HttpPost("entries")]
    public IActionResult Add()
    {
        using var channel = GrpcChannel.ForAddress("http://ledger:8080");
        var ledger = new Ledger.LedgerClient(channel);
        ledger.AddEntry(new Entry());
        return Ok();
    }
}
`,
  });
  assert.deepEqual(r.links, [
    `GET /quotes/{symbol} | grpc://\${env:Grpc__Quotes:https://quotes:5001}/shop.v1.Quotes/GetQuote -> ${QUOTE}`,
    'POST /quotes/entries | grpc://ledger:8080/shop.v1.Ledger/AddEntry -> unmapped ledger',
  ]);
  assert.deepEqual(r.edges.map((e: any) => e.tls).sort(), [false, true]);
});

const POM = '<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>web</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>';
const BOOT = `package x;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n@SpringBootApplication\npublic class App { public static void main(String[] a) { org.springframework.boot.SpringApplication.run(App.class, a); } }\n`;
test('Java: stub from a channel bean, deadline on the call, and @GrpcClient with a configured address', async () => {
  const r = await client({
    'web/pom.xml': POM,
    'web/src/main/resources/application.yml': 'quotes:\n  host: quotes\ngrpc:\n  client:\n    ledger:\n      address: static://ledger:9090\n      negotiationType: PLAINTEXT\n',
    'web/src/main/java/x/App.java': BOOT,
    'web/src/main/java/x/Web.java': `package x;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import java.util.concurrent.TimeUnit;
import net.devh.boot.grpc.client.inject.GrpcClient;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;
import shop.v1.*;
@RestController
public class Web {
  private final QuotesGrpc.QuotesBlockingStub quotes;
  @GrpcClient("ledger") private LedgerGrpc.LedgerBlockingStub ledger;
  public Web(@Value("\${quotes.host}") String host) {
    ManagedChannel channel = ManagedChannelBuilder.forAddress("quotes", 50051).usePlaintext().build();
    this.quotes = QuotesGrpc.newBlockingStub(channel);
  }
  @GetMapping("/q/{symbol}") public String q(@PathVariable String symbol) {
    return quotes.withDeadlineAfter(2, TimeUnit.SECONDS).getQuote(GetQuoteRequest.newBuilder().setSymbol(symbol).build()).toString();
  }
  @PostMapping("/entries") public void add() { ledger.addEntry(Entry.newBuilder().build()); }
}
`,
  });
  assert.deepEqual(r.links, [
    `GET /q/{symbol} | grpc://quotes:50051/shop.v1.Quotes/GetQuote -> ${QUOTE}`,
    'POST /entries | grpc://ledger:9090/shop.v1.Ledger/AddEntry -> unmapped ledger',
  ]);
  assert.deepEqual(r.calls.map((c: any) => c.tls), [false, false]);
});

const pyApp = (addr: string, method = 'GetQuote'): Tree => ({
  'web/requirements.txt': 'flask\ngrpcio\n',
  'web/app.py': `import grpc\nimport quotes_pb2_grpc\nfrom flask import Flask\napp = Flask(__name__)\nstub = quotes_pb2_grpc.QuotesStub(grpc.insecure_channel(${addr}))\n@app.route("/q")\ndef q():\n    return str(stub.${method}(None))\n`,
});
test('linking: a public host stays a third party, an unknown address falls back on the method, a missing service is named', async () => {
  assert.deepEqual((await client(pyApp('"api.vendor.com:443"'))).links, ['GET /q | grpc://api.vendor.com:443/shop.v1.Quotes/GetQuote -> external api.vendor.com']);
  const unread = await client(pyApp('load_address()'));
  assert.deepEqual([unread.edges[0].to_endpoint, unread.edges[0].confidence], [QUOTE, 'Medium']);
  assert.deepEqual((await client(pyApp('"pricing:50051"'))).edges.map((e: any) => [e.to_endpoint, e.confidence]), [[QUOTE, 'Medium']]);
  assert.deepEqual((await client(pyApp('"pricing:50051"'), { server: false })).links, ['GET /q | grpc://pricing:50051/shop.v1.Quotes/GetQuote -> unmapped pricing']);
  assert.deepEqual((await client(pyApp('load_address()'), { server: false })).edges.map((e: any) => [e.status, e.path]), [['unresolved', '/shop.v1.Quotes/GetQuote']]);
});

test('linking: without the .proto file the package is unknown, and the link says so', async () => {
  const r = await client(pyApp('load_address()'), { proto: false });
  assert.deepEqual([r.calls[0].path, r.edges[0].to_endpoint, r.edges[0].confidence], ['/Quotes/GetQuote', QUOTE, 'Low']);
});

test('two services implementing one method are not guessed between', async () => {
  const twin = Object.fromEntries(Object.entries(SERVER).map(([k, v]) => [k.replace(/^quotes\//, 'quotes-eu/'), typeof v === 'string' ? v.replace('module acme/quotes\n', 'module acme/quotes-eu\n') : v])) as Tree;
  const scanOf = (t: Tree, n: string) => withTree(t, async (root) => (await scan(root, n)).bundle as any);
  const [a, b, c] = await Promise.all([scanOf(SERVER, 'a'), scanOf(twin, 'b'), scanOf({ 'proto/quotes.proto': PROTO, ...pyApp('load_address()') }, 'c')]);
  const e = modelOf(a, b, c).edges.find((x) => x.protocol === 'gRPC')!;
  assert.equal(e.status, 'unresolved');
  assert.match(e.resolution.join(' '), /quotes.*quotes-eu|quotes-eu.*quotes/);
});

test('an attribute called "stub" that holds something else is not a gRPC client, whatever a parameter of that name is elsewhere', async () => {
  const r = await client({
    'web/requirements.txt': 'fastapi\ngrpcio\nrequests\n',
    'web/app.py': `import grpc, requests, os
from fastapi import FastAPI, Depends
from gen.quotes_pb2_grpc import QuotesStub
app = FastAPI()
HOST = os.getenv("H", "quotes")
async def get_stub():
    async with grpc.aio.insecure_channel("%s:%d" % (HOST, 50051)) as channel:
        yield QuotesStub(channel)
@app.get("/a")
async def a(stub: QuotesStub = Depends(get_stub)):
    return await stub.GetQuote(None)
class Http:
    def __init__(self):
        self.stub = requests.Session()
    def go(self):
        return self.stub.GetQuote("x")
@app.get("/b")
def b():
    return Http().go()
`,
  });
  assert.deepEqual(r.links, [`GET /a | grpc://\${env:H:quotes}:50051/shop.v1.Quotes/GetQuote -> ${QUOTE}`]);
});

test('Java: channel and stub as Spring beans, host and port from configuration', async () => {
  const r = await client({
    'web/pom.xml': POM,
    'web/src/main/resources/application.properties': 'quotes.host=quotes\nquotes.port=6565\n',
    'web/src/main/java/x/App.java': BOOT,
    'web/src/main/java/x/Conf.java': `package x;
import io.grpc.*; import org.springframework.context.annotation.*; import org.springframework.beans.factory.annotation.Value;
@Configuration public class Conf {
  @Value("\${quotes.host}") private String host;
  @Value("\${quotes.port}") private int port;
  @Bean ManagedChannel ch() { return ManagedChannelBuilder.forAddress(host, port).usePlaintext().build(); }
  @Bean QuotesGrpc.QuotesFutureStub stub(ManagedChannel ch) { return QuotesGrpc.newFutureStub(ch); }
}`,
    'web/src/main/java/x/C.java': `package x;
import org.springframework.web.bind.annotation.*;
@RestController public class C {
  private final QuotesGrpc.QuotesFutureStub q;
  public C(QuotesGrpc.QuotesFutureStub q) { this.q = q; }
  @GetMapping("/a") public String a() throws Exception { return q.getQuote(Q.newBuilder().build()).get().toString(); }
}`,
  });
  assert.deepEqual(r.links, [`GET /a | grpc://\${cfg:quotes.host}:\${cfg:quotes.port}/shop.v1.Quotes/GetQuote -> ${QUOTE}`]);
  assert.equal(r.edges[0].confidence, 'High');
});

test('Go and C#: a default used when the environment is empty; one service at two addresses', async () => {
  const [go, cs] = await Promise.all([client({
    'web/go.mod': GOMOD('web'),
    'web/main.go': `package main
import ("flag"; "os"; pb "x/genpb"; "github.com/gin-gonic/gin"; "google.golang.org/grpc"; "google.golang.org/grpc/credentials/insecure")
var addr = flag.String("quotes", "quotes:7000", "address")
func dial(a string) *grpc.ClientConn { conn, err := grpc.NewClient(a, grpc.WithTransportCredentials(insecure.NewCredentials())); if err != nil { panic(err) }; return conn }
func main() {
  primary := pb.NewQuotesClient(dial(*addr))
  backupAddr := os.Getenv("BACKUP_ADDR")
  if backupAddr == "" { backupAddr = "backup:7001" }
  backup := pb.NewQuotesClient(dial(backupAddr))
  r := gin.Default()
  r.GET("/a", func(c *gin.Context) { primary.GetQuote(c, nil) })
  r.GET("/b", func(c *gin.Context) { backup.GetQuote(c, nil) })
  r.Run()
}
`,
  }), client({
    'Web/Web.csproj': CSPROJ,
    'Web/Program.cs': `var builder = WebApplication.CreateBuilder(args);
builder.Services.AddGrpcClient<Quotes.QuotesClient>("q", o => o.Address = new Uri(Environment.GetEnvironmentVariable("QUOTES") ?? "http://quotes:80"));
var app = builder.Build();
app.MapGet("/a", async (Quotes.QuotesClient client) => await client.GetQuoteAsync(new Q()));
app.Run();
`,
    'Web/QuoteService.cs': `public class QuoteService(Quotes.QuotesClient quotes) { public async Task<R> Go() { return await quotes.GetQuoteAsync(new Q()); } }`,
  })]);
  assert.deepEqual(go.calls.map((c: any) => c.url_template).sort(), ['grpc://${env:BACKUP_ADDR:backup:7001}/shop.v1.Quotes/GetQuote', 'grpc://quotes:7000/shop.v1.Quotes/GetQuote']);
  assert.deepEqual(cs.links, ['-', 'GET /a'].map((x) => `${x} | grpc://\${env:QUOTES:http://quotes:80}/shop.v1.Quotes/GetQuote -> ${QUOTE}`));
});
