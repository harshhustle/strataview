import requests
from celery import Celery
from celery.schedules import crontab
import redis
from events.channels import Channels

app = Celery('billing', broker='redis://redis:6379/0')
r = redis.Redis(host='redis')


@app.task
def charge(order_id):
    requests.post('http://payments:8080/charge', json={'order_id': order_id})
    r.publish(Channels.BILLING_CHARGED, order_id)


app.conf.beat_schedule = {
    'nightly-charge': {'task': 'tasks.charge', 'schedule': crontab(hour=2, minute=0)},
}
