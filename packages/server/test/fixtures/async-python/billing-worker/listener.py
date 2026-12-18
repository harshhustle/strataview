import psycopg2
import redis

r = redis.Redis(host='redis')
conn = psycopg2.connect('postgresql://billing@db/billing')


def on_billing(message):
    cur = conn.cursor()
    cur.execute('INSERT INTO ledger (event) VALUES (%s)', (message['data'],))


def start():
    p = r.pubsub()
    p.psubscribe(**{'billing.*': on_billing})
    p.run_in_thread()
