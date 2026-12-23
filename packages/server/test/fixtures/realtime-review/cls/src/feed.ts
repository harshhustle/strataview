import { WebSocketServer } from 'ws';
import { db } from './db';

export class Feed {
  private wss: WebSocketServer;
  constructor(server: any) {
    this.wss = new WebSocketServer({ server, path: '/feed' });
    this.wss.on('connection', (ws) => {
      ws.on('message', async (d) => {
        const { id } = JSON.parse(d.toString());
        await db.query('DELETE FROM jobs WHERE id=$1', [id]);
      });
    });
  }
  broadcast(text: string) {
    this.wss.clients.forEach((c) => c.send(text));
  }
}
