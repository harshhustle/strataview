package main

import (
	"context"
	"database/sql"

	"github.com/IBM/sarama"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/redis/go-redis/v9"
	"github.com/robfig/cron/v3"
	"example.com/events"
)

const auditQueue = "https://sqs.eu-west-1.amazonaws.com/123456789012/audit-events"

var db *sql.DB
var rdb *redis.Client
var sqsClient *sqs.Client

type ledgerHandler struct{}

func (ledgerHandler) Setup(sarama.ConsumerGroupSession) error   { return nil }
func (ledgerHandler) Cleanup(sarama.ConsumerGroupSession) error { return nil }
func (h ledgerHandler) ConsumeClaim(sess sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	for msg := range claim.Messages() {
		db.Exec("INSERT INTO ledger_entries (payload) VALUES ($1)", msg.Value)
		rdb.Publish(context.Background(), events.LedgerUpdated, string(msg.Key))
	}
	return nil
}

func settle() {
	sqsClient.SendMessage(context.Background(), &sqs.SendMessageInput{QueueUrl: aws.String(auditQueue), MessageBody: aws.String("settled")})
}

func main() {
	c := cron.New()
	c.AddFunc("0 3 * * *", settle)
	c.Start()
	group, _ := sarama.NewConsumerGroup([]string{"kafka:9092"}, "ledger", nil)
	for {
		group.Consume(context.Background(), []string{"payments"}, ledgerHandler{})
	}
}
