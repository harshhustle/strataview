import { Server, Socket } from 'socket.io';
import { db } from './db';

export class Hub {
  private readonly io: Server;
  constructor(http: any) {
    this.io = new Server(http);
    this.io.on('connection', this.onConnection);
    this.io.of('/bound').on('connection', this.onBound.bind(this));
  }
  private onConnection = (socket: Socket) => {
    socket.on('order:cancel', async ({ id }) => {
      await this.cancel(id);
      this.io.emit('order:cancelled', { id });
    });
  };
  private onBound(socket: Socket) {
    socket.on('order:hold', this.hold);
  }
  private hold = async ({ id }: { id: string }) => {
    await db.query('UPDATE orders SET held = true WHERE id=$1', [id]);
  };
  private async cancel(id: string) {
    await db.query('DELETE FROM orders WHERE id=$1', [id]);
  }
}
