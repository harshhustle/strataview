const express = require('express');
const { createClient } = require('redis');
const { SNSClient, PublishCommand } = require('@aws-sdk/client-sns');

const app = express();
const sns = new SNSClient({});
const sub = createClient({ url: process.env.REDIS_URL });

async function onOrderCached(message) {
  await sns.send(new PublishCommand({ TopicArn: 'arn:aws:sns:eu-west-1:123456789012:order-notifications', Message: message }));
}

sub.subscribe('cache.orders', onOrderCached);
sub.pSubscribe('cache.*', (message, channel) => console.log(channel, message));

app.post('/notify', async (req, res) => {
  await sns.send(new PublishCommand({ TopicArn: 'arn:aws:sns:eu-west-1:123456789012:order-notifications', Message: req.body.text }));
  res.sendStatus(202);
});

app.listen(3000);
