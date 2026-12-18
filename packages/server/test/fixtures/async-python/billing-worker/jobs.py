import boto3
from apscheduler.schedulers.background import BackgroundScheduler

sns = boto3.client('sns')
scheduler = BackgroundScheduler()


def reconcile():
    sns.publish(TopicArn='arn:aws:sns:eu-west-1:123456789012:reconciliations', Message='done')


scheduler.add_job(reconcile, 'cron', minute='*/10')
