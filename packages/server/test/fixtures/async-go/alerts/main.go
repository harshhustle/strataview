package main

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/redis/go-redis/v9"
)

var snsClient *sns.Client

func listen(rdb *redis.Client) {
	sub := rdb.PSubscribe(context.Background(), "ledger.*")
	for msg := range sub.Channel() {
		snsClient.Publish(context.Background(), &sns.PublishInput{TopicArn: aws.String("arn:aws:sns:eu-west-1:123456789012:ledger-alerts"), Message: aws.String(msg.Payload)})
	}
}

func main() {
	listen(redis.NewClient(&redis.Options{Addr: "redis:6379"}))
}
