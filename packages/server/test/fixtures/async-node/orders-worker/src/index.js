const cron = require('node-cron');
const { Kafka } = require('kafkajs');
const { SQSClient, SendMessageCommand } = require('@aws-sdk/client-sqs');
const Redis = require('ioredis');
const { Pool } = require('pg');
const topics = require('./topics');

const kafka = new Kafka({ clientId: 'orders-worker', brokers: ['kafka:9092'] });
const producer = kafka.producer();
const consumer = kafka.consumer({ groupId: 'orders-worker' });
const sqs = new SQSClient({});
const pub = new Redis(process.env.REDIS_URL);
const pool = new Pool();

async function syncOrders() {
  await producer.send({ topic: topics.ORDERS, messages: [{ value: 'sync' }] });
  await sqs.send(new SendMessageCommand({ QueueUrl: process.env.AUDIT_QUEUE_URL || 'https://sqs.eu-west-1.amazonaws.com/123456789012/audit-events', MessageBody: 'x' }));
}

async function handlePayment({ message }) {
  await pool.query('INSERT INTO payments (id) VALUES ($1)', [message.key]);
  await pub.publish('cache.orders', String(message.key));
}

cron.schedule('*/5 * * * *', syncOrders, { timezone: 'UTC' });

async function main() {
  await consumer.subscribe({ topic: 'payments' });
  await consumer.run({ eachMessage: handlePayment });
}
main();
