package main

import (
	"context"
	"net"
	"net/http"
	"os"

	pb "example.com/quotes-grpc/gen"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type server struct{ pb.UnimplementedQuotesServer }

func (s *server) Get(ctx context.Context, req *pb.QuoteRequest) (*pb.Quote, error) {
	http.Get("http://pricing/api/prices")
	return &pb.Quote{}, nil
}

func (s *server) Watch(req *pb.QuoteRequest, stream pb.Quotes_WatchServer) error {
	return stream.Send(&pb.Quote{})
}

func (s *server) helper() {}

func authUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	token := md.Get("authorization")
	if len(token) == 0 || token[0] != os.Getenv("TOKEN") {
		return nil, status.Error(codes.Unauthenticated, "no token")
	}
	return handler(ctx, req)
}

func main() {
	lis, _ := net.Listen("tcp", ":9090")
	s := grpc.NewServer(grpc.ChainUnaryInterceptor(authUnary))
	pb.RegisterQuotesServer(s, &server{})
	s.Serve(lis)
}
