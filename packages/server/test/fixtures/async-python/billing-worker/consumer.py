import boto3
from kafka import KafkaConsumer
from tasks import charge

sqs = boto3.client('sqs')


def run():
    consumer = KafkaConsumer('orders', bootstrap_servers='kafka:9092')
    for msg in consumer:
        charge.delay(msg.value)
        sqs.send_message(QueueUrl='https://sqs.eu-west-1.amazonaws.com/123456789012/audit-events', MessageBody='charged')
